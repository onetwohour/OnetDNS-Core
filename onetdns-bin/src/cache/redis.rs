//! Client for the external shared cache, implementing only the commands this server uses.
//! Connections are pooled and each command borrows one; the lock is held only to check connections
//! out and in and to read or change the circuit state, while connecting and round trips happen
//! outside it.
//!
//! A slow or dead cache must never stall query handling: a query waits only on a read, and stores
//! and deletes go to one writer thread. Each command has a short deadline, a slow reply counts as a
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

/// A store or delete waiting for the writer thread.
enum WriteCommand {
    Setex {
        key: Vec<u8>,
        secs: u64,
        value: Vec<u8>,
    },
    Del {
        key: Vec<u8>,
    },
}

type Queued = (Arc<RedisClient>, WriteCommand);

impl WriteCommand {
    fn name(&self) -> &'static str {
        match self {
            WriteCommand::Setex { .. } => "SETEX",
            WriteCommand::Del { .. } => "DEL",
        }
    }

    /// What it holds while it waits.
    fn held(&self) -> usize {
        size_of::<Queued>()
            + match self {
                WriteCommand::Setex { key, value, .. } => key.len() + value.len(),
                WriteCommand::Del { key } => key.len(),
            }
    }

    fn append_to(self, request: &mut Vec<u8>) {
        match self {
            WriteCommand::Setex { key, secs, value } => {
                encode(
                    request,
                    &[b"SETEX", &key, secs.to_string().as_bytes(), &value],
                );
            }
            WriteCommand::Del { key } => encode(request, &[b"DEL", &key]),
        }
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
    fn push(&self, client: &Arc<RedisClient>, command: WriteCommand) -> bool {
        let bytes = command.held();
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
        if self.sender.send((Arc::clone(client), command)).is_ok() {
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
        let bytes = run.iter().map(WriteCommand::held).sum::<usize>();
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

pub struct RedisOptions {
    pub addr: SocketAddr,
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
    addr: SocketAddr,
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
    fn succeeded(mut self) {
        self.settled = true;
        self.client.on_success(self.admission);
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
    /// Connects on first use.
    pub fn new(options: RedisOptions) -> Self {
        let RedisOptions { addr, tls, auth } = options;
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
            addr,
            tls,
            auth,
            idle: Mutex::new(Vec::new()),
            circuit: Mutex::new(Circuit::Closed),
            rejected: AtomicU64::new(0),
            dropped_writes: AtomicU64::new(0),
            #[cfg(test)]
            pending_writes: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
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

    /// Only a successful probe closes the circuit.
    fn on_success(&self, admission: Admission) {
        if admission != Admission::Probe {
            return;
        }
        *self.circuit.lock_recover() = Circuit::Closed;
        onetdns_core::info!(event = "cachedb.recovered", addr = %self.addr, "Shared cache is answering again; resumed using it");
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
        if opened {
            self.note_unavailable(error);
        }
    }

    /// Logged only when the circuit opens. Without it, a completely dead shared cache would go
    /// unnoticed, since queries keep being answered.
    fn note_unavailable(&self, error: &std::io::Error) {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            onetdns_core::warn!(event = "cachedb.credentials_rejected", addr = %self.addr, error = %error, cooldown_secs = FAILURE_COOLDOWN.as_secs(), "Shared cache rejected the configured user name or password; skipping it for now. Queries are still answered but the cache is not shared");
        } else {
            onetdns_core::warn!(event = "cachedb.unavailable", addr = %self.addr, error = %error, cooldown_secs = FAILURE_COOLDOWN.as_secs(), "Cannot reach the shared cache; skipping it for now. Queries are still answered but the cache is not shared");
        }
    }

    /// Includes TLS and authentication. `QuotaExceeded` means no upstream socket was to be had.
    fn connect(&self, deadline: Instant) -> std::io::Result<Connection> {
        let any = if self.addr.is_ipv4() {
            IpAddr::from(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::from(Ipv6Addr::UNSPECIFIED)
        };
        let stream = upstream::connect(self.addr, (any, 0).into(), time_left(deadline)?)?;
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
    /// restarts, or when the peer closed it while idle, the idle connection is already dead. Reads,
    /// stores and deletes are all safe to resend, and resending a run of writes in order leaves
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
        match self.exchange(&request(), replies, deadline, read) {
            Ok(()) => outcome.succeeded(),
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
            onetdns_core::warn!(event = "cachedb.command_rejected", addr = %self.addr, command = command, count = count, reply = %message, "Shared cache server rejected a command; the cache is not being shared");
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

    /// Queued; the reply is not awaited and failures are ignored.
    pub fn setex(self: &Arc<Self>, key: Vec<u8>, secs: u64, value: Vec<u8>) {
        let secs = secs.max(1);
        self.write_later(WriteCommand::Setex { key, secs, value });
    }

    /// Queued; the reply is not awaited and failures are ignored.
    pub fn del(self: &Arc<Self>, key: Vec<u8>) {
        self.write_later(WriteCommand::Del { key });
    }

    /// Query answers never depend on a store or delete, so queries have no reason to wait on the
    /// round trip. Dropped when the writes waiting already hold their memory share.
    fn write_later(self: &Arc<Self>, command: WriteCommand) {
        let Some(queue) = write_queue() else {
            return;
        };
        if !queue.push(self, command) {
            self.note_write_dropped();
        }
    }

    /// Sends a run in order on one connection and reads the replies only after writing the last,
    /// since a write's reply says no more than whether it was stored.
    fn send_writes(&self, commands: Vec<WriteCommand>) {
        let names: Vec<&str> = commands.iter().map(WriteCommand::name).collect();
        let request = || {
            let mut request = Vec::new();
            for command in commands {
                command.append_to(&mut request);
            }
            request
        };
        self.command(request, names.len(), None, &mut |index, reply| {
            self.note_reply(names[index], &reply);
        });
    }

    /// Writes pile up faster than the shared cache takes them; answers still go out but are not
    /// shared with other servers.
    fn note_write_dropped(&self) {
        let count = self.dropped_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "cachedb.write_dropped", addr = %self.addr, count = count, "Shared cache write queue is full, so an answer was not shared; the shared cache accepts writes more slowly than this server produces them");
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
/// Fake Redis for tests, handling only GET, SETEX, DEL, and AUTH.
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
                    (b"DEL", [_, key]) => {
                        let removed = store.lock_recover().remove(key).is_some();
                        format!(":{}\r\n", u8::from(removed)).into_bytes()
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

/// Resolved again for every chain build; resolving once would keep using the old server after
/// an address change.
pub(crate) fn cachedb_redis_addr(
    host: &str,
    port: u16,
    bootstrap: &[IpAddr],
) -> Result<SocketAddr, String> {
    let ip = crate::resolver::upstream::resolve_host_via_bootstrap(host, bootstrap).ok_or_else(
        || format!("Could not resolve cachedb_redis_host={host}; host names need bootstrap"),
    )?;
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::fake::{Behavior, FakeRedis};
    use super::*;
    use std::net::TcpListener;

    fn plain_client(addr: SocketAddr) -> Arc<RedisClient> {
        Arc::new(RedisClient::new(RedisOptions {
            addr,
            tls: None,
            auth: None,
        }))
    }

    #[test]
    fn connection_failure_opens_fast_fail_circuit() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let client = plain_client(addr);

        assert!(client.get(b"missing").is_none());
        assert!(matches!(*client.circuit.lock_recover(), Circuit::Open(_)));

        let started = Instant::now();
        assert!(client.get(b"missing-again").is_none());
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[test]
    /// Sharing one connection under a lock would make each command wait for the previous round
    /// trip, and since that is not a failure, the circuit would not open and every query would pay
    /// the delay. Commands prefer idle connections, so had they waited for each other, the fake
    /// would accept only one connection.
    ///
    /// Not judged by elapsed time or circuit state: a brief stall of the test machine could push
    /// concurrent commands past the round-trip deadline, open the circuit, and stretch the time.
    fn slow_cache_does_not_serialize_concurrent_commands() {
        let fake = FakeRedis::start(Behavior {
            delay: ROUNDTRIP_TIMEOUT / 4,
            ..Behavior::default()
        });
        let client = plain_client(fake.addr);
        let workers: Vec<_> = (0..8)
            .map(|index| {
                let client = client.clone();
                std::thread::spawn(move || client.get(format!("key-{index}").as_bytes()))
            })
            .collect();
        for worker in workers {
            assert!(worker.join().unwrap().is_none());
        }
        let connections = fake.connections.load(Ordering::Acquire);
        assert!(
            connections > 1,
            "commands waited for each other: the cache accepted {connections} connection(s)"
        );
    }

    /// Set in the child process `a_command_without_a_socket_is_skipped` starts.
    #[cfg(unix)]
    const CHILD: &str = "ONETDNS_REDIS_TEST_CHILD";

    #[cfg(unix)]
    #[test]
    /// Taking every upstream socket place would starve the tests running beside it, so a child
    /// process of this binary takes them and runs `skips_without_a_socket` alone.
    fn a_command_without_a_socket_is_skipped() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cache::redis::tests::skips_without_a_socket"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "자식 프로세스의 시험이 통과하지 않았습니다:\n{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    /// Skips without waiting and does not count it as a failure. Runs only in the child process.
    fn skips_without_a_socket() {
        if std::env::var_os(CHILD).is_none() {
            return;
        }
        // Upstream sockets are capped at a quarter of the soft descriptor limit, which the process
        // reads once, so lowering it first makes taking every place cost a few sockets.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit and setrlimit only read and write the struct passed.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur = limit.rlim_cur.min(64);
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
        }
        let fake = FakeRedis::start(Behavior::default());
        let client = plain_client(fake.addr);
        let any = (Ipv4Addr::UNSPECIFIED, 0).into();
        let held: Vec<_> = std::iter::from_fn(|| upstream::udp(any).ok()).collect();
        let refused = upstream::udp(any).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::QuotaExceeded);

        let started = Instant::now();
        assert!(client.get(b"busy").is_none());
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
        assert_eq!(fake.connections.load(Ordering::Acquire), 0);

        drop(held);
        client.setex(b"busy".to_vec(), 60, b"v".to_vec());
        client.wait_for_writes();
        assert_eq!(client.get(b"busy").as_deref(), Some(b"v".as_slice()));
    }

    #[test]
    fn idle_connections_are_reused() {
        let fake = FakeRedis::start(Behavior::default());
        let client = plain_client(fake.addr);
        client.setex(b"k".to_vec(), 60, b"v".to_vec());
        client.wait_for_writes();
        for _ in 0..5 {
            assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));
        }
        assert_eq!(fake.connections.load(Ordering::Acquire), 1);
    }

    #[test]
    fn closed_idle_connection_is_replaced_without_opening_the_circuit() {
        let fake = FakeRedis::start(Behavior {
            close_after_reply: true,
            ..Behavior::default()
        });
        let client = plain_client(fake.addr);
        client.setex(b"k".to_vec(), 60, b"v".to_vec());
        client.wait_for_writes();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));
        assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
        assert_eq!(fake.connections.load(Ordering::Acquire), 2);
    }

    #[test]
    /// Slowness within the command deadline alone would not count as failure, so the circuit would
    /// not open and every query would wait that long.
    fn slow_replies_open_the_circuit() {
        let fake = FakeRedis::start(Behavior {
            delay: ROUNDTRIP_TIMEOUT * 5,
            ..Behavior::default()
        });
        let client = plain_client(fake.addr);
        let started = Instant::now();
        assert!(client.get(b"k").is_none());
        let waited = started.elapsed();
        assert!(
            waited < ROUNDTRIP_TIMEOUT * 3,
            "the lookup waited for the slow reply: {waited:?}"
        );
        assert!(matches!(*client.circuit.lock_recover(), Circuit::Open(_)));

        let started = Instant::now();
        assert!(client.get(b"k").is_none());
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[test]
    /// The fake holds replies until the test releases them; a write waiting on the reply would hit
    /// its deadline first, fail, and store nothing.
    fn writes_do_not_wait_for_the_reply() {
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fake = FakeRedis::start(Behavior {
            hold: Some(release.clone()),
            ..Behavior::default()
        });
        let client = plain_client(fake.addr);
        client.setex(b"k".to_vec(), 60, b"v".to_vec());
        client.del(b"gone".to_vec());
        release.store(true, Ordering::Release);
        client.wait_for_writes();
        assert_eq!(fake.value(b"k").as_deref(), Some(b"v".as_slice()));
        assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
        assert_eq!(fake.commands.load(Ordering::Acquire), 2);
    }

    #[test]
    /// Held replies keep the writer busy with the first write while the rest wait in the queue.
    fn writes_to_a_key_land_in_the_order_queued() {
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fake = FakeRedis::start(Behavior {
            hold: Some(release.clone()),
            ..Behavior::default()
        });
        let client = plain_client(fake.addr);
        client.setex(b"kept".to_vec(), 60, b"first".to_vec());
        client.del(b"kept".to_vec());
        client.setex(b"kept".to_vec(), 60, b"last".to_vec());
        client.setex(b"gone".to_vec(), 60, b"v".to_vec());
        client.del(b"gone".to_vec());
        release.store(true, Ordering::Release);
        client.wait_for_writes();
        assert_eq!(
            fake.value(b"kept").as_deref(),
            Some(b"last".as_slice()),
            "나중에 넣은 쓰기가 먼저 닿았습니다"
        );
        assert_eq!(
            fake.value(b"gone"),
            None,
            "지우기가 담기보다 먼저 닿았습니다"
        );
    }

    #[test]
    /// The fake replies only once three commands have arrived, so a writer waiting for each reply
    /// before sending the next command would time out on the first.
    fn a_run_of_writes_goes_out_before_any_reply_is_read() {
        let fake = FakeRedis::start(Behavior {
            replies_after: 3,
            ..Behavior::default()
        });
        let client = plain_client(fake.addr);
        let setex = |key: &[u8]| WriteCommand::Setex {
            key: key.to_vec(),
            secs: 60,
            value: b"v".to_vec(),
        };
        let del = WriteCommand::Del { key: b"a".to_vec() };
        client.send_writes(vec![setex(b"a"), del, setex(b"b")]);
        assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
        assert_eq!(
            fake.keys(),
            [b"b".to_vec()],
            "몰아 보낸 쓰기가 다 닿지 않았습니다"
        );
    }

    #[test]
    /// Writes waiting to be sent are held in memory, so past the share a write is refused until
    /// the thread has sent the ones before it.
    fn the_write_queue_holds_no_more_than_its_share() {
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fake = FakeRedis::start(Behavior {
            hold: Some(release.clone()),
            ..Behavior::default()
        });
        let client = plain_client(fake.addr);
        let del = |key: &[u8]| WriteCommand::Del { key: key.to_vec() };
        let queue = WriteQueue::start(del(b"a").held() * 2).unwrap();
        assert!(queue.push(&client, del(b"a")));
        assert!(queue.push(&client, del(b"b")));
        assert!(
            !queue.push(&client, del(b"c")),
            "몫을 넘는 쓰기를 받았습니다"
        );
        release.store(true, Ordering::Release);
        client.wait_for_writes();
        assert!(
            queue.push(&client, del(b"d")),
            "보낸 쓰기의 몫이 돌아오지 않았습니다"
        );
        client.wait_for_writes();
        assert_eq!(fake.commands.load(Ordering::Acquire), 3);
    }

    #[test]
    /// A probe vanishing without a result opens the circuit as a failure; otherwise it would stay
    /// probing and never use the shared cache again.
    fn only_one_command_probes_and_only_it_closes_the_circuit() {
        let client = plain_client(SocketAddr::from(([127, 0, 0, 1], 1)));
        *client.circuit.lock_recover() = Circuit::Open(Instant::now());

        assert_eq!(client.admit(), Some(Admission::Probe));
        assert_eq!(client.admit(), None, "a second command must not probe too");

        drop(Outcome {
            client: &client,
            admission: Admission::Probe,
            settled: false,
        });
        assert!(
            matches!(*client.circuit.lock_recover(), Circuit::Open(until) if until > Instant::now())
        );

        *client.circuit.lock_recover() = Circuit::Open(Instant::now());
        assert_eq!(client.admit(), Some(Admission::Probe));
        client.on_success(Admission::Normal);
        assert_eq!(*client.circuit.lock_recover(), Circuit::Probing);
        client.on_success(Admission::Probe);
        assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
        assert_eq!(client.admit(), Some(Admission::Normal));
    }

    #[test]
    fn late_failure_of_an_earlier_command_leaves_the_open_circuit_alone() {
        let client = plain_client(SocketAddr::from(([127, 0, 0, 1], 1)));
        let error = std::io::Error::from(std::io::ErrorKind::TimedOut);
        client.on_failure(Admission::Normal, &error);
        let Circuit::Open(first) = *client.circuit.lock_recover() else {
            panic!("the first failure must open the circuit");
        };
        std::thread::sleep(Duration::from_millis(20));
        client.on_failure(Admission::Normal, &error);
        assert_eq!(*client.circuit.lock_recover(), Circuit::Open(first));
    }

    #[test]
    /// Without a username, it authenticates as the default user.
    fn every_new_connection_authenticates() {
        for username in [Some("dns".to_string()), None] {
            let fake = FakeRedis::start(Behavior {
                credentials: Some((username.clone(), "correct-password".into())),
                ..Behavior::default()
            });
            let client = Arc::new(RedisClient::new(RedisOptions {
                addr: fake.addr,
                tls: None,
                auth: Some(RedisAuth {
                    username,
                    password: "correct-password".into(),
                }),
            }));
            client.setex(b"k".to_vec(), 60, b"v".to_vec());
            client.wait_for_writes();
            assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));
            assert_eq!(*client.circuit.lock_recover(), Circuit::Closed);
        }
    }

    #[test]
    fn rejected_credentials_open_the_circuit_before_any_command() {
        let fake = FakeRedis::start(Behavior {
            credentials: Some((Some("dns".into()), "correct-password".into())),
            ..Behavior::default()
        });
        fake.insert(b"k".to_vec(), b"v".to_vec());
        let client = RedisClient::new(RedisOptions {
            addr: fake.addr,
            tls: None,
            auth: Some(RedisAuth {
                username: Some("dns".into()),
                password: "wrong-password".into(),
            }),
        });
        assert!(client.get(b"k").is_none());
        assert!(matches!(*client.circuit.lock_recover(), Circuit::Open(_)));
        assert_eq!(fake.commands.load(Ordering::Acquire), 0);
    }

    #[test]
    fn tls_connection_checks_the_certificate_name() {
        let (certs, key) = onetdns_transport::self_signed_material("redis.test").unwrap();
        let roots = TrustStore::from_ders([certs[0].as_slice()]);
        let server =
            Arc::new(onetdns_tls::ServerConfig::from_pkcs8(certs[0].clone(), &key).unwrap());
        let fake = FakeRedis::start(Behavior {
            tls: Some(server),
            ..Behavior::default()
        });
        let tls_client = |server_name: &str| {
            Arc::new(RedisClient::new(RedisOptions {
                addr: fake.addr,
                tls: Some(RedisTls {
                    server_name: server_name.to_string(),
                    roots: roots.clone(),
                }),
                auth: None,
            }))
        };

        let client = tls_client("redis.test");
        client.setex(b"k".to_vec(), 60, b"v".to_vec());
        client.wait_for_writes();
        assert_eq!(client.get(b"k").as_deref(), Some(b"v".as_slice()));

        let impostor = tls_client("other.test");
        assert!(impostor.get(b"k").is_none());
        assert!(matches!(*impostor.circuit.lock_recover(), Circuit::Open(_)));
    }

    #[test]
    /// A large value is read partly from the buffer and the rest straight from the socket; losing
    /// or rereading bytes at that boundary would make the next command read the previous reply.
    fn large_reply_keeps_the_pooled_connection_in_step() {
        let fake = FakeRedis::start(Behavior::default());
        let client = plain_client(fake.addr);
        let large: Vec<u8> = (0..=u8::MAX).cycle().take(MAX_BULK_REPLY).collect();
        fake.insert(b"large".to_vec(), large.clone());
        fake.insert(b"small".to_vec(), b"v".to_vec());
        for _ in 0..3 {
            assert_eq!(client.get(b"large").as_deref(), Some(large.as_slice()));
            assert_eq!(client.get(b"small").as_deref(), Some(b"v".as_slice()));
            assert!(client.get(b"missing").is_none());
        }
        assert_eq!(fake.connections.load(Ordering::Acquire), 1);
    }

    #[test]
    fn resp_numeric_fields_are_strict_and_arrays_cannot_desync_connection() {
        assert!(parse_i64(b"12").is_ok());
        assert!(parse_i64(b"").is_err());
        assert!(parse_i64(b"12x").is_err());

        let read = |reply: &[u8]| read_reply(&mut &reply[..]);
        assert!(read(b"$wat\r\n").is_err());
        assert!(read(b"$-2\r\n").is_err());
        assert!(read(b"*1\r\n$3\r\nfoo\r\n").is_err());
        assert!(matches!(read(b"$-1\r\n"), Ok(RespValue::Nil)));
        assert!(matches!(read(b"$3\r\nfoo\r\n"), Ok(RespValue::Bulk(value)) if value == b"foo"));
    }

    #[test]
    fn resp_reader_survives_mutated_replies() {
        use onetdns_core::fuzz::{havoc, Rng};
        let seeds: [&[u8]; 5] = [
            b"+OK\r\n",
            b"-ERR wrong\r\n",
            b":42\r\n",
            b"$5\r\nhello\r\n",
            b"*-1\r\n",
        ];
        let mut rng = Rng::new(0x5245_4449_535f_5245);
        for round in 0..20_000 {
            let input = if round % 3 == 0 {
                rng.rand_bytes(64)
            } else {
                havoc(&mut rng, seeds[round % seeds.len()])
            };
            let _ = read_reply(&mut input.as_slice());
        }
    }
}
