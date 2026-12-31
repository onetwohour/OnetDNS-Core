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
/// No value this server stores is longer.
const MAX_BULK_REPLY: usize = crate::resolver::layers::LONGEST_SHARED_VALUE;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(1);
/// Far shorter than a connect: the cache only helps if faster than asking upstream.
const ROUNDTRIP_TIMEOUT: Duration = Duration::from_millis(100);
/// Trying a dead cache on every query is slower than skipping it.
const FAILURE_COOLDOWN: Duration = Duration::from_secs(5);

struct Store {
    key: Vec<u8>,
    /// Unix time, so waiting does not lengthen the value's life.
    expires_at: u64,
    value: Vec<u8>,
}

type Queued = (Arc<RedisClient>, Store);

impl Store {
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

struct WriteQueue {
    sender: mpsc::Sender<Queued>,
    held: Arc<AtomicUsize>,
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

type CacheTcp = DeadlineTcp<upstream::Socket<TcpStream>>;

enum Connection {
    /// Reply lines are read a byte at a time.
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
    pub server_name: String,
    pub roots: Arc<TrustStore>,
}

pub struct RedisAuth {
    pub username: Option<String>,
    pub password: SecretString,
}

pub struct RedisServer {
    host: String,
    port: u16,
    bootstrap: Vec<IpAddr>,
}

impl RedisServer {
    /// Through bootstrap servers only: asking this server would be circular.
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
    pub tls: Option<RedisTls>,
    pub auth: Option<RedisAuth>,
}

/// One command probes after the cooldown, or all would pay a dead cache's timeout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Circuit {
    Closed,
    Open(Instant),
    Probing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admission {
    Normal,
    Probe,
}

enum Exchange {
    Busy,
    Failed(std::io::Error),
}

pub struct RedisClient {
    server: RedisServer,
    found: Mutex<Option<SocketAddr>>,
    tls: Option<ClientConfig>,
    auth: Option<RedisAuth>,
    idle: Mutex<Vec<Connection>>,
    circuit: Mutex<Circuit>,
    rejected: AtomicU64,
    dropped_writes: AtomicU64,
    #[cfg(test)]
    pending_writes: std::sync::atomic::AtomicUsize,
}

/// Unsettled counts as a failure, or a lost probe would leave the circuit probing forever.
struct Outcome<'a> {
    client: &'a RedisClient,
    admission: Admission,
    settled: bool,
}

impl Outcome<'_> {
    fn succeeded(mut self, rejected: bool) {
        self.settled = true;
        self.client.on_success(self.admission, rejected);
    }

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

    /// A cache that rejects commands is reachable without being shared.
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

    fn on_skip(&self, admission: Admission) {
        if admission == Admission::Probe {
            *self.circuit.lock_recover() = Circuit::Open(Instant::now());
        }
    }

    /// A command sent before the circuit opened does not hold off the probe.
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

    fn note_unavailable(&self, error: &std::io::Error) {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            onetdns_core::warn!(event = "cachedb.credentials_rejected", addr = %self.server, error = %error, cooldown_secs = FAILURE_COOLDOWN.as_secs(), "Shared cache rejected the configured user name or password; skipping it for now. Queries are still answered but the cache is not shared");
        } else {
            onetdns_core::warn!(event = "cachedb.unavailable", addr = %self.server, error = %error, cooldown_secs = FAILURE_COOLDOWN.as_secs(), "Cannot reach the shared cache; skipping it for now. Queries are still answered but the cache is not shared");
        }
    }

    fn connect(&self, deadline: Instant) -> std::io::Result<Connection> {
        let addr = self.locate(deadline)?;
        let any = if addr.is_ipv4() {
            IpAddr::from(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::from(Ipv6Addr::UNSPECIFIED)
        };
        let stream = upstream::start_connect(addr, (any, 0).into())?;
        let mut tcp = DeadlineTcp::connecting(stream, deadline)?;
        // A command is a small write and then a wait, so Nagle's delay would add to the query.
        let _ = tcp.get_ref().set_nodelay(true);
        let mut connection = match &self.tls {
            None => Connection::Plain(BufReader::new(tcp)),
            Some(config) => {
                let session = client_handshake(&mut tcp, config.clone()).map_err(|error| {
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

    /// Resent once: the peer may have closed an idle connection. Resending is safe here.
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

    /// The only sign of a cache that answers but stores nothing, as when out of memory.
    fn note_reply(&self, command: &str, value: &RespValue) {
        let RespValue::Error(message) = value else {
            return;
        };
        let count = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "cachedb.command_rejected", addr = %self.server, command = command, count = count, reply = %message, "Shared cache server rejected a command; the cache is not being shared");
        }
    }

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

    fn note_write_dropped(&self) {
        let count = self.dropped_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "cachedb.write_dropped", addr = %self.server, count = count, "Shared cache write queue is full, so an answer was not shared; the shared cache accepts writes more slowly than this server produces them");
        }
    }
}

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

/// Sized up front: a growing buffer would leave unwiped copies of the password.
fn write_and_read<S: Read + Write>(stream: &mut S, args: &[&[u8]]) -> std::io::Result<RespValue> {
    let capacity = 32 + args.iter().map(|a| a.len() + 32).sum::<usize>();
    let mut req = Zeroizing::new(Vec::with_capacity(capacity));
    encode(&mut req, args);
    stream.write_all(&req)?;
    stream.flush()?;
    read_reply(stream)
}

fn encode(request: &mut Vec<u8>, args: &[&[u8]]) {
    let _ = write!(request, "*{}\r\n", args.len());
    for arg in args {
        let _ = write!(request, "${}\r\n", arg.len());
        request.extend_from_slice(arg);
        request.extend_from_slice(b"\r\n");
    }
}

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

/// Consumes arrays to the end, or the rest would read as the next reply.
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
#[path = "../../tests/unit/cache/redis/testing.rs"]
pub(crate) mod testing;

#[cfg(test)]
#[path = "../../tests/unit/cache/redis.rs"]
mod tests;
