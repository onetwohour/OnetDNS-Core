//! Client for the external shared cache, implementing only the commands this server uses.
//! Connections are pooled and each command borrows one; the lock is held only to check connections
//! out and in and to read or change the circuit state, while connecting and round trips happen
//! outside it.
//!
//! A slow or dead cache must never stall query handling: a query waits only on a read, and stores
//! go to one writer thread. Each command has a short deadline, a slow reply counts as a
//! failure, a command that finds no idle connection and no upstream socket to open is skipped
//! rather than waiting, and after a failure the cache is skipped for a while.

use std::io::{BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::memory::Holder;
use onetdns_core::tcp::{time_left, DeadlineTcp};
use onetdns_core::{upstream, MutexExt, SecretString};
use onetdns_tls::{client_handshake, ClientConfig, TlsStream, TrustStore, MAX_FRAGMENT};
use zeroize::Zeroizing;

const MAX_RESP_LINE: usize = 4 * 1024;
/// Values this server stores are one DNS message plus its envelope, just over 64 KiB. Each
/// connection may hold this much at once, so this times the connection count bounds the memory for
/// reply values.
const MAX_BULK_REPLY: usize = 128 * 1024;
/// Covers connecting, TLS, authentication, and resending on a new connection after an idle one
/// dropped.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(1);
/// What each step on an established connection may take: writing a TLS record's worth of the
/// request, or reading one reply. Past it the command fails and the circuit opens. Without it, a
/// cache that answers slowly would never open the circuit, and every query would wait that long.
/// The shared cache is only useful if faster than asking upstream again, so this is far shorter
/// than a connect, which takes several trips.
const ROUNDTRIP_TIMEOUT: Duration = Duration::from_millis(100);
/// Trying a dead cache on every query is slower than skipping it.
const FAILURE_COOLDOWN: Duration = Duration::from_secs(5);

/// A store waiting for the writer thread.
struct Store {
    key: Vec<u8>,
    /// Unix time the value expires at, so the time it waits does not lengthen its life.
    expires_at: u64,
    value: Vec<u8>,
}

type Queued = (Arc<RedisClient>, Store);

impl Store {
    /// What it holds while it waits.
    fn held(&self) -> usize {
        size_of::<Queued>() + self.key.len() + self.value.len()
    }

    fn append_to(self, request: &mut Vec<u8>) {
        let secs = self
            .expires_at
            .saturating_sub(onetdns_core::unix_now())
            .max(1);
        encode(
            request,
            &[
                b"SETEX",
                &self.key,
                secs.to_string().as_bytes(),
                &self.value,
            ],
        );
    }
}

/// Writes from every client wait here for one thread, which sends them in the order queued.
struct WriteQueue {
    sender: mpsc::Sender<Queued>,
    /// Bytes the writes queued or being sent hold.
    held: Arc<AtomicUsize>,
    /// Bytes they may hold together.
    share: usize,
}

impl WriteQueue {
    fn start(share: usize) -> std::io::Result<Self> {
        let (sender, waiting) = mpsc::channel();
        let held = Arc::new(AtomicUsize::new(0));
        let sent = Arc::clone(&held);
        std::thread::Builder::new()
            .name("onetdns-cachedb-write".into())
            .spawn(move || send_in_order(&waiting, &sent))?;
        Ok(WriteQueue {
            sender,
            held,
            share,
        })
    }

    /// False when the writes waiting already hold the share, or the thread is gone.
    fn push(&self, client: &Arc<RedisClient>, store: Store) -> bool {
        let bytes = store.held();
        let fits = self
            .held
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                held.checked_add(bytes).filter(|held| *held <= self.share)
            })
            .is_ok();
        if !fits {
            return false;
        }
        #[cfg(test)]
        client.pending_writes.fetch_add(1, Ordering::AcqRel);
        if self.sender.send((Arc::clone(client), store)).is_ok() {
            return true;
        }
        self.held.fetch_sub(bytes, Ordering::Relaxed);
        #[cfg(test)]
        client.pending_writes.fetch_sub(1, Ordering::AcqRel);
        false
    }
}

/// Started on first use; None when its thread could not start.
fn write_queue() -> Option<&'static WriteQueue> {
    static QUEUE: OnceLock<Option<WriteQueue>> = OnceLock::new();
    QUEUE
        .get_or_init(|| match WriteQueue::start(Holder::SharedCacheWrites.bytes()) {
            Ok(queue) => Some(queue),
            Err(error) => {
                onetdns_core::warn!(event = "cachedb.write_worker_start_failed", %error, "Could not start the shared cache write thread; answers this server resolves will not reach the shared cache");
                None
            }
        })
        .as_ref()
}

/// Takes what is waiting as runs of one client's writes and sends each run on one connection.
fn send_in_order(waiting: &mpsc::Receiver<Queued>, held: &AtomicUsize) {
    let mut next = waiting.recv().ok();
    while let Some((client, command)) = next.take() {
        let mut run = vec![command];
        while let Ok((other, command)) = waiting.try_recv() {
            if !Arc::ptr_eq(&other, &client) {
                next = Some((other, command));
                break;
            }
            run.push(command);
        }
        let bytes = run.iter().map(Store::held).sum::<usize>();
        #[cfg(test)]
        let count = run.len();
        client.send_writes(run);
        held.fetch_sub(bytes, Ordering::Relaxed);
        #[cfg(test)]
        client.pending_writes.fetch_sub(count, Ordering::AcqRel);
        if next.is_none() {
            next = waiting.recv().ok();
        }
    }
}

/// TCP to the cache. It holds an upstream socket place, like the sockets toward DNS servers.
type CacheTcp = DeadlineTcp<upstream::Socket<TcpStream>>;

enum Connection {
    /// Reply lines are read a byte at a time, so without buffering every byte would be a socket
    /// read. TLS buffers decrypted records already.
    Plain(BufReader<CacheTcp>),
    Tls(Box<TlsStream<CacheTcp>>),
}

impl Connection {
    fn set_deadline(&mut self, deadline: Instant) {
        match self {
            Connection::Plain(tcp) => tcp.get_mut().set_deadline(deadline),
            Connection::Tls(tls) => tls.inner_mut().set_deadline(deadline),
        }
    }
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Connection::Plain(tcp) => tcp.read(buf),
            Connection::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Connection::Plain(tcp) => tcp.get_mut().write(buf),
            Connection::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Connection::Plain(tcp) => tcp.get_mut().flush(),
            Connection::Tls(tls) => tls.flush(),
        }
    }
}

pub struct RedisTls {
    /// The Redis host from the config.
    pub server_name: String,
    pub roots: TrustStore,
}

/// Sent with AUTH after connecting.
pub struct RedisAuth {
    /// ACL user; None authenticates as the default user.
    pub username: Option<String>,
    pub password: SecretString,
}

/// Where the shared cache listens.
pub struct RedisServer {
    /// An address, or a name resolved through `bootstrap`.
    host: String,
    port: u16,
    bootstrap: Vec<IpAddr>,
}

impl RedisServer {
    /// A name is resolved only through bootstrap servers: asking this server would be circular.
    pub fn new(host: String, port: u16, bootstrap: Vec<IpAddr>) -> Result<Self, String> {
        let server = RedisServer {
            host,
            port,
            bootstrap,
        };
        if server.address().is_none() && server.bootstrap.is_empty() {
            return Err(format!(
                "cachedb_redis_host={} is a host name, which needs bootstrap",
                server.host
            ));
        }
        Ok(server)
    }

    fn address(&self) -> Option<SocketAddr> {
        let ip = self.host.parse::<IpAddr>().ok()?;
        Some(SocketAddr::new(ip, self.port))
    }
}

impl From<SocketAddr> for RedisServer {
    fn from(addr: SocketAddr) -> Self {
        RedisServer {
            host: addr.ip().to_string(),
            port: addr.port(),
            bootstrap: Vec::new(),
        }
    }
}

impl std::fmt::Display for RedisServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.address() {
            Some(addr) => addr.fmt(f),
            None => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

pub struct RedisOptions {
    pub server: RedisServer,
    /// None connects in plain text.
    pub tls: Option<RedisTls>,
    /// None skips authentication.
    pub auth: Option<RedisAuth>,
}

/// Opens on failure; after the cooldown, only one command probes, and only its success closes it
/// again. If every query tried to connect when the cooldown ended, all of them would pay a dead
/// cache's connect timeout together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Circuit {
    Closed,
    /// Skipped until this instant.
    Open(Instant),
    /// One command is probing; the rest are skipped.
    Probing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admission {
    /// Sent while the circuit was closed.
    Normal,
    /// Decides whether the circuit closes.
    Probe,
}

enum Exchange {
    /// No upstream socket was to be had, so nothing was sent; not a cache failure.
    Busy,
    Failed(std::io::Error),
}

pub struct RedisClient {
    server: RedisServer,
    /// Where a name in `server` was found. A failure forgets it, so a cache that moved is found
    /// again without rebuilding the chain.
    found: Mutex<Option<SocketAddr>>,
    /// Built once and shared by every connection, so the trust store is not cloned or reread per
    /// connection. None connects in plain text.
    tls: Option<ClientConfig>,
    auth: Option<RedisAuth>,
    idle: Mutex<Vec<Connection>>,
    circuit: Mutex<Circuit>,
    /// Error replies from the server; logged at powers of two.
    rejected: AtomicU64,
    /// Writes dropped on a full queue; logged at powers of two.
    dropped_writes: AtomicU64,
    #[cfg(test)]
    /// Queued writes not yet finished, for tests waiting on them.
    pending_writes: std::sync::atomic::AtomicUsize,
}

/// Applies one command's result to the circuit. If a probe vanished without a result, the circuit
/// would stay probing and never use the shared cache again, so an unsettled outcome counts as a
/// failure.
struct Outcome<'a> {
    client: &'a RedisClient,
    admission: Admission,
    settled: bool,
}

impl Outcome<'_> {
    /// `rejected`: the cache answered some of it with an error.
    fn succeeded(mut self, rejected: bool) {
        self.settled = true;
        self.client.on_success(self.admission, rejected);
    }

    /// No upstream socket was to be had.
    fn skipped(mut self) {
        self.settled = true;
        self.client.on_skip(self.admission);
    }

    fn failed(mut self, error: &std::io::Error) {
        self.settled = true;
        self.client.on_failure(self.admission, error);
    }
}

impl Drop for Outcome<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.client.on_failure(
                self.admission,
                &std::io::Error::other("The shared cache command did not finish"),
            );
        }
    }
}

impl RedisClient {
    /// Connects on first use. A name is resolved then too, by one command alone: the circuit
    /// starts open, as if a connection had failed.
    pub fn new(options: RedisOptions) -> Self {
        let RedisOptions { server, tls, auth } = options;
        let found = server.address();
        let circuit = match found {
            Some(_) => Circuit::Closed,
            None => Circuit::Open(Instant::now()),
        };
        let tls = tls.map(|tls| ClientConfig {
            server_name: tls.server_name,
            verify_name: true,
            roots: Some(tls.roots),
            insecure_verifier: None,
            alpn: Vec::new(),
            client_cert: None,
            session: None,
            enable_early_data: false,
            send_key_share: true,
            key_exchange: onetdns_tls::KeyExchangePolicy::PreferHybrid,
        });
        RedisClient {
            server,
            found: Mutex::new(found),
            tls,
            auth,
            idle: Mutex::new(Vec::new()),
            circuit: Mutex::new(circuit),
            rejected: AtomicU64::new(0),
            dropped_writes: AtomicU64::new(0),
            #[cfg(test)]
            pending_writes: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn server(&self) -> &RedisServer {
        &self.server
    }

    /// None means do not send.
    fn admit(&self) -> Option<Admission> {
        let mut circuit = self.circuit.lock_recover();
        match *circuit {
            Circuit::Closed => Some(Admission::Normal),
            Circuit::Open(until) if Instant::now() < until => None,
            Circuit::Open(_) => {
                *circuit = Circuit::Probing;
                Some(Admission::Probe)
            }
            Circuit::Probing => None,
        }
    }

    /// Only a successful probe closes the circuit. A cache that answers but rejects commands is
    /// reachable without being shared, and the log tells the two apart.
    fn on_success(&self, admission: Admission, rejected: bool) {
        if admission != Admission::Probe {
            return;
        }
        *self.circuit.lock_recover() = Circuit::Closed;
        if rejected {
            onetdns_core::warn!(event = "cachedb.reachable", addr = %self.server, "Shared cache is reachable again but rejects commands; the cache is not being shared");
        } else {
            onetdns_core::info!(event = "cachedb.recovered", addr = %self.server, "Shared cache is answering again; resumed using it");
        }
    }

    /// A probe that could not be sent leaves probing to the next command.
    fn on_skip(&self, admission: Admission) {
        if admission == Admission::Probe {
            *self.circuit.lock_recover() = Circuit::Open(Instant::now());
        }
    }

    /// Only a command sent while the circuit was closed opens it; a command finishing after it
    /// opened was sent earlier and does not hold off the probe. Opening also drops idle
    /// connections, which are already dead by the time the cache returns.
    fn on_failure(&self, admission: Admission, error: &std::io::Error) {
        let opened = {
            let mut circuit = self.circuit.lock_recover();
            let opened = match (admission, *circuit) {
                (Admission::Probe, _) => false,
                (Admission::Normal, Circuit::Closed) => true,
                (Admission::Normal, _) => return,
            };
            *circuit = Circuit::Open(Instant::now() + FAILURE_COOLDOWN);
            opened
        };
        drop(std::mem::take(&mut *self.idle.lock_recover()));
        if self.server.address().is_none() {
            *self.found.lock_recover() = None;
        }
        if opened {
            self.note_unavailable(error);
        }
    }

    /// Logged only when the circuit opens. Without it, a completely dead shared cache would go
    /// unnoticed, since queries keep being answered.
    fn note_unavailable(&self, error: &std::io::Error) {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            onetdns_core::warn!(event = "cachedb.credentials_rejected", addr = %self.server, error = %error, cooldown_secs = FAILURE_COOLDOWN.as_secs(), "Shared cache rejected the configured user name or password; skipping it for now. Queries are still answered but the cache is not shared");
        } else {
            onetdns_core::warn!(event = "cachedb.unavailable", addr = %self.server, error = %error, cooldown_secs = FAILURE_COOLDOWN.as_secs(), "Cannot reach the shared cache; skipping it for now. Queries are still answered but the cache is not shared");
        }
    }

    /// Includes TLS and authentication. `QuotaExceeded` means no upstream socket was to be had.
    fn connect(&self, deadline: Instant) -> std::io::Result<Connection> {
        let addr = self.locate(deadline)?;
        let any = if addr.is_ipv4() {
            IpAddr::from(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::from(Ipv6Addr::UNSPECIFIED)
        };
        let stream = upstream::connect(addr, (any, 0).into(), time_left(deadline)?)?;
        let mut tcp = DeadlineTcp::new(stream, deadline);
        // A command is one small write followed by a wait for the reply, so Nagle delay would
        // become query delay.
        let _ = tcp.get_ref().set_nodelay(true);
        let mut connection = match &self.tls {
            None => Connection::Plain(BufReader::new(tcp)),
            Some(config) => {
                let session = client_handshake(&mut tcp, config).map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("TLS handshake with the shared cache failed: {error}"),
                    )
                })?;
                Connection::Tls(Box::new(TlsStream::new(session, tcp)))
            }
        };
        if let Some(auth) = &self.auth {
            authenticate(&mut connection, auth)?;
        }
        Ok(connection)
    }

    /// Where the cache was last found, or where its name resolves now.
    fn locate(&self, deadline: Instant) -> std::io::Result<SocketAddr> {
        if let Some(addr) = *self.found.lock_recover() {
            return Ok(addr);
        }
        let server = &self.server;
        let (ip, _ttl) = onetdns_forward::resolve_via_bootstrap(
            &server.host,
            &server.bootstrap,
            time_left(deadline)?,
        )
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "Could not resolve {} through the bootstrap servers",
                    server.host
                ),
            )
        })?;
        let addr = SocketAddr::new(ip, server.port);
        *self.found.lock_recover() = Some(addr);
        Ok(addr)
    }

    /// `fresh` skips idle connections and connects anew. Returns the connection and whether it was
    /// idle.
    fn checkout(&self, deadline: Instant, fresh: bool) -> Result<(Connection, bool), Exchange> {
        if !fresh {
            if let Some(connection) = self.idle.lock_recover().pop() {
                return Ok((connection, true));
            }
        }
        match self.connect(deadline) {
            Ok(connection) => Ok((connection, false)),
            Err(error) if error.kind() == std::io::ErrorKind::QuotaExceeded => Err(Exchange::Busy),
            Err(error) => Err(Exchange::Failed(error)),
        }
    }

    /// When an idle connection fails, the request is sent once more on a new one: after the cache
    /// restarts, or when the peer closed it while idle, the idle connection is already dead.
    /// Reads and stores are both safe to resend, and resending a run of writes in order leaves
    /// every key as sending it once would.
    ///
    /// A failed connection is never returned to the pool: reusing an out-of-step connection would
    /// read the previous command's reply as the next one's.
    fn exchange(
        &self,
        request: &[u8],
        replies: usize,
        deadline: Option<Instant>,
        read: &mut dyn FnMut(usize, RespValue),
    ) -> Result<(), Exchange> {
        let connect_by = || deadline.unwrap_or_else(|| Instant::now() + COMMAND_TIMEOUT);
        let (mut connection, reused) = self.checkout(connect_by(), false)?;
        match pipeline(&mut connection, request, replies, deadline, read) {
            Ok(()) => {
                self.idle.lock_recover().push(connection);
                return Ok(());
            }
            Err(error) if !reused => return Err(Exchange::Failed(error)),
            // Closing it first frees its socket place for the new connection.
            Err(_) => drop(connection),
        }
        let (mut connection, _) = self.checkout(connect_by(), true)?;
        pipeline(&mut connection, request, replies, deadline, read).map_err(Exchange::Failed)?;
        self.idle.lock_recover().push(connection);
        Ok(())
    }

    /// Builds the request only when the cache is not being skipped, sends it, and passes each of
    /// its `replies` replies to `read`. With no `deadline`, nothing waits on the command, so only
    /// connecting and each step are timed.
    fn command(
        &self,
        request: impl FnOnce() -> Vec<u8>,
        replies: usize,
        deadline: Option<Instant>,
        read: &mut dyn FnMut(usize, RespValue),
    ) {
        let Some(admission) = self.admit() else {
            return;
        };
        let outcome = Outcome {
            client: self,
            admission,
            settled: false,
        };
        let mut rejected = false;
        let mut tally = |index, reply: RespValue| {
            rejected |= matches!(reply, RespValue::Error(_));
            read(index, reply);
        };
        match self.exchange(&request(), replies, deadline, &mut tally) {
            Ok(()) => outcome.succeeded(rejected),
            Err(Exchange::Busy) => outcome.skipped(),
            Err(Exchange::Failed(error)) => outcome.failed(&error),
        }
    }

    /// Logs error replies. Connecting and the round trip succeeded, so the circuit stays closed;
    /// this is the only place a cache stuck doing nothing, out of memory for example, shows up.
    fn note_reply(&self, command: &str, value: &RespValue) {
        let RespValue::Error(message) = value else {
            return;
        };
        let count = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "cachedb.command_rejected", addr = %self.server, command = command, count = count, reply = %message, "Shared cache server rejected a command; the cache is not being shared");
        }
    }

    /// A failure reads as absent.
    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let request = || {
            let mut request = Vec::new();
            encode(&mut request, &[b"GET", key]);
            request
        };
        let mut value = None;
        let deadline = Instant::now() + COMMAND_TIMEOUT;
        self.command(request, 1, Some(deadline), &mut |_, reply| {
            value = Some(reply)
        });
        let value = value?;
        self.note_reply("GET", &value);
        match value {
            RespValue::Bulk(b) => Some(b),
            _ => None,
        }
    }

    /// Queued; the reply is not awaited and failures are ignored. The value expires `secs` from
    /// now.
    ///
    /// Query answers never depend on a store, so queries have no reason to wait on the round
    /// trip. Dropped when the writes waiting already hold their memory share.
    pub fn setex(self: &Arc<Self>, key: Vec<u8>, secs: u64, value: Vec<u8>) {
        let Some(queue) = write_queue() else {
            return;
        };
        let expires_at = onetdns_core::unix_now().saturating_add(secs.max(1));
        let store = Store {
            key,
            expires_at,
            value,
        };
        if !queue.push(self, store) {
            self.note_write_dropped();
        }
    }

    /// Sends a run in order on one connection and reads the replies only after writing the last,
    /// since a write's reply says no more than whether it was stored.
    fn send_writes(&self, stores: Vec<Store>) {
        let count = stores.len();
        let request = || {
            let mut request = Vec::new();
            for store in stores {
                store.append_to(&mut request);
            }
            request
        };
        self.command(request, count, None, &mut |_, reply| {
            self.note_reply("SETEX", &reply);
        });
    }

    /// Writes pile up faster than the shared cache takes them; answers still go out but are not
    /// shared with other servers.
    fn note_write_dropped(&self) {
        let count = self.dropped_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "cachedb.write_dropped", addr = %self.server, count = count, "Shared cache write queue is full, so an answer was not shared; the shared cache accepts writes more slowly than this server produces them");
        }
    }

    #[cfg(test)]
    pub(crate) fn wait_for_writes(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.pending_writes.load(Ordering::Acquire) > 0 {
            assert!(
                Instant::now() < deadline,
                "shared cache writes did not finish"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Fails with PermissionDenied when the server answers with an error.
fn authenticate(connection: &mut Connection, auth: &RedisAuth) -> std::io::Result<()> {
    let password = auth.password.as_bytes();
    let reply = match &auth.username {
        Some(username) => write_and_read(connection, &[b"AUTH", username.as_bytes(), password]),
        None => write_and_read(connection, &[b"AUTH", password]),
    }?;
    match reply {
        RespValue::Simple(_) => Ok(()),
        RespValue::Error(message) => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("The shared cache rejected the credentials: {message}"),
        )),
        _ => Err(std::io::ErrorKind::InvalidData.into()),
    }
}

enum RespValue {
    Simple(#[allow(dead_code)] String),
    Bulk(Vec<u8>),
    Nil,
    Int(#[allow(dead_code)] i64),
    Error(String),
}

/// Writes `request`, then reads `replies` replies. Each step, a TLS record's worth of the request
/// or one reply, gets ROUNDTRIP_TIMEOUT and none runs past `deadline`, so a long run of writes is
/// timed by its progress.
fn pipeline(
    connection: &mut Connection,
    request: &[u8],
    replies: usize,
    deadline: Option<Instant>,
    read: &mut dyn FnMut(usize, RespValue),
) -> std::io::Result<()> {
    let step = || {
        let step = Instant::now() + ROUNDTRIP_TIMEOUT;
        deadline.map_or(step, |deadline| deadline.min(step))
    };
    for record in request.chunks(MAX_FRAGMENT) {
        connection.set_deadline(step());
        connection.write_all(record)?;
    }
    connection.flush()?;
    for index in 0..replies {
        connection.set_deadline(step());
        read(index, read_reply(connection)?);
    }
    Ok(())
}

/// The request buffer is wiped after writing, since AUTH carries the password. It is sized to the
/// full length up front: a growing buffer would leave unwiped earlier copies behind.
fn write_and_read<S: Read + Write>(stream: &mut S, args: &[&[u8]]) -> std::io::Result<RespValue> {
    let capacity = 32 + args.iter().map(|a| a.len() + 32).sum::<usize>();
    let mut req = Zeroizing::new(Vec::with_capacity(capacity));
    encode(&mut req, args);
    stream.write_all(&req)?;
    stream.flush()?;
    read_reply(stream)
}

/// A RESP array of bulk strings, the form the server reads commands in.
fn encode(request: &mut Vec<u8>, args: &[&[u8]]) {
    let _ = write!(request, "*{}\r\n", args.len());
    for arg in args {
        let _ = write!(request, "${}\r\n", arg.len());
        request.extend_from_slice(arg);
        request.extend_from_slice(b"\r\n");
    }
}

/// With a length cap.
fn read_line<R: Read>(stream: &mut R) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        if stream.read(&mut b)? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        if b[0] == b'\r' {
            stream.read_exact(&mut b)?;
            if b[0] != b'\n' {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            break;
        }
        out.push(b[0]);
        if out.len() > MAX_RESP_LINE {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
    }
    Ok(out)
}

/// Array replies must be consumed to the end; stopping midway would leave bytes read as the next
/// command's reply.
fn read_reply<R: Read>(stream: &mut R) -> std::io::Result<RespValue> {
    let line = read_line(stream)?;
    if line.is_empty() {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let rest = &line[1..];
    match line[0] {
        b'+' => Ok(RespValue::Simple(
            String::from_utf8_lossy(rest).into_owned(),
        )),
        b'-' => Ok(RespValue::Error(String::from_utf8_lossy(rest).into_owned())),
        b':' => Ok(RespValue::Int(parse_i64(rest)?)),
        b'$' => {
            let len = parse_i64(rest)?;
            if len == -1 {
                return Ok(RespValue::Nil);
            }
            if len < 0 {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let len = usize::try_from(len).map_err(|_| std::io::ErrorKind::InvalidData)?;
            if len > MAX_BULK_REPLY {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf)?;
            let mut crlf = [0u8; 2];
            stream.read_exact(&mut crlf)?;
            if crlf != *b"\r\n" {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            Ok(RespValue::Bulk(buf))
        }
        b'*' => {
            let count = parse_i64(rest)?;
            if count == -1 {
                Ok(RespValue::Nil)
            } else {
                Err(std::io::ErrorKind::InvalidData.into())
            }
        }
        _ => Err(std::io::ErrorKind::InvalidData.into()),
    }
}

fn parse_i64(b: &[u8]) -> std::io::Result<i64> {
    std::str::from_utf8(b)
        .map_err(|_| std::io::ErrorKind::InvalidData)?
        .parse()
        .map_err(|_| std::io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
/// Fake Redis for tests, handling only GET, SETEX, and AUTH.
pub(crate) mod fake {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use onetdns_core::MutexExt;

    #[derive(Clone, Default)]
    pub(crate) struct Behavior {
        /// Before every reply.
        pub(crate) delay: Duration,
        /// Username and password AUTH must carry; None accepts without authentication.
        pub(crate) credentials: Option<(Option<String>, String)>,
        pub(crate) tls: Option<Arc<onetdns_tls::ServerConfig>>,
        /// Close the connection after one reply.
        pub(crate) close_after_reply: bool,
        /// Data commands get no reply until this turns true.
        pub(crate) hold: Option<Arc<AtomicBool>>,
        /// Replies wait until this many commands have arrived and then go out together, so a
        /// client waiting for each reply before sending the next command never gets one.
        pub(crate) replies_after: usize,
    }

    /// Stops accepting when dropped.
    pub(crate) struct FakeRedis {
        pub(crate) addr: SocketAddr,
        /// Tests read and write it directly.
        pub(crate) store: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
        pub(crate) connections: Arc<AtomicUsize>,
        /// Data commands handled; AUTH is not counted.
        pub(crate) commands: Arc<AtomicUsize>,
        stop: Arc<AtomicBool>,
    }

    impl FakeRedis {
        pub(crate) fn start(behavior: Behavior) -> FakeRedis {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let store = Arc::new(Mutex::new(HashMap::new()));
            let connections = Arc::new(AtomicUsize::new(0));
            let commands = Arc::new(AtomicUsize::new(0));
            let stop = Arc::new(AtomicBool::new(false));
            {
                let store = store.clone();
                let connections = connections.clone();
                let commands = commands.clone();
                let stop = stop.clone();
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        let Ok(stream) = stream else {
                            continue;
                        };
                        connections.fetch_add(1, Ordering::AcqRel);
                        let store = store.clone();
                        let commands = commands.clone();
                        let behavior = behavior.clone();
                        std::thread::spawn(move || serve(stream, &store, &commands, &behavior));
                    }
                });
            }
            FakeRedis {
                addr,
                store,
                connections,
                commands,
                stop,
            }
        }

        pub(crate) fn value(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.store.lock_recover().get(key).cloned()
        }

        pub(crate) fn keys(&self) -> Vec<Vec<u8>> {
            self.store.lock_recover().keys().cloned().collect()
        }

        /// What anyone able to write to Redis can do.
        pub(crate) fn insert(&self, key: Vec<u8>, value: Vec<u8>) {
            self.store.lock_recover().insert(key, value);
        }
    }

    impl Drop for FakeRedis {
        /// Connects once to wake the blocked accept.
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.addr);
        }
    }

    fn serve(
        mut stream: TcpStream,
        store: &Mutex<HashMap<Vec<u8>, Vec<u8>>>,
        commands: &AtomicUsize,
        behavior: &Behavior,
    ) {
        match &behavior.tls {
            None => handle(&mut stream, store, commands, behavior),
            Some(config) => {
                let Ok(session) = onetdns_tls::server_handshake(&mut stream, config) else {
                    return;
                };
                let mut tls = onetdns_tls::TlsStream::new(session, stream);
                handle(&mut tls, store, commands, behavior);
            }
        }
    }

    fn handle<S: Read + Write>(
        stream: &mut S,
        store: &Mutex<HashMap<Vec<u8>, Vec<u8>>>,
        commands: &AtomicUsize,
        behavior: &Behavior,
    ) {
        let mut authenticated = behavior.credentials.is_none();
        let mut owed = Vec::new();
        let mut owed_replies = 0;
        while let Some(args) = read_command(stream) {
            std::thread::sleep(behavior.delay);
            let name = args[0].to_ascii_uppercase();
            if let Some(release) = behavior.hold.as_ref().filter(|_| name != b"AUTH") {
                while !release.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            let reply = if name == b"AUTH" {
                let (username, password) = match args.as_slice() {
                    [_, password] => (None, password.clone()),
                    [_, username, password] => (Some(username.clone()), password.clone()),
                    _ => (None, Vec::new()),
                };
                let accepted = behavior.credentials.as_ref().is_some_and(|(user, pass)| {
                    user.as_ref().map(|user| user.as_bytes().to_vec()) == username
                        && pass.as_bytes() == password.as_slice()
                });
                authenticated |= accepted;
                if accepted {
                    b"+OK\r\n".to_vec()
                } else {
                    b"-WRONGPASS invalid username-password pair\r\n".to_vec()
                }
            } else if !authenticated {
                b"-NOAUTH Authentication required.\r\n".to_vec()
            } else {
                commands.fetch_add(1, Ordering::AcqRel);
                match (name.as_slice(), args.as_slice()) {
                    (b"GET", [_, key]) => match store.lock_recover().get(key) {
                        Some(value) => {
                            let mut reply = format!("${}\r\n", value.len()).into_bytes();
                            reply.extend_from_slice(value);
                            reply.extend_from_slice(b"\r\n");
                            reply
                        }
                        None => b"$-1\r\n".to_vec(),
                    },
                    (b"SETEX", [_, key, _, value]) => {
                        store.lock_recover().insert(key.clone(), value.clone());
                        b"+OK\r\n".to_vec()
                    }
                    _ => b"-ERR unknown command\r\n".to_vec(),
                }
            };
            owed.extend_from_slice(&reply);
            owed_replies += 1;
            if owed_replies < behavior.replies_after {
                continue;
            }
            if stream.write_all(&owed).is_err() || behavior.close_after_reply {
                return;
            }
            owed.clear();
            owed_replies = 0;
        }
    }

    fn read_line<S: Read>(stream: &mut S) -> Option<Vec<u8>> {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).ok()?;
            if byte[0] == b'\n' && line.last() == Some(&b'\r') {
                line.pop();
                return Some(line);
            }
            line.push(byte[0]);
        }
    }

    fn read_command<S: Read>(stream: &mut S) -> Option<Vec<Vec<u8>>> {
        let header = read_line(stream)?;
        let count: usize = std::str::from_utf8(header.strip_prefix(b"*")?)
            .ok()?
            .parse()
            .ok()?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let length = read_line(stream)?;
            let length: usize = std::str::from_utf8(length.strip_prefix(b"$")?)
                .ok()?
                .parse()
                .ok()?;
            let mut value = vec![0u8; length + 2];
            stream.read_exact(&mut value).ok()?;
            value.truncate(length);
            args.push(value);
        }
        (!args.is_empty()).then_some(args)
    }
}

#[cfg(test)]
mod tests;
