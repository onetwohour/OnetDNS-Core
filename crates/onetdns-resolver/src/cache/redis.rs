use std::io::{BufReader, Error, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::fs::read_regular;
use onetdns_core::memory::{Budget, Holder, Share};
use onetdns_core::tcp::{time_left, DeadlineTcp, INITIAL_TIMEOUT, SUSPECT_AFTER};
use onetdns_core::{upstream, MutexExt, SecretString};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_tls::{client_handshake, ClientConfig, TlsStream, TrustStore, MAX_FRAGMENT};
use zeroize::Zeroizing;

/// Bump the version when the key derivation or the value format changes.
pub const SHARED_KEY_PREFIX: &str = "onetdns:v6:";
pub(crate) const MAC_LEN: usize = 32;
pub const LONGEST_SHARED_VALUE: usize = MAC_LEN + 8 + MAX_DNS_WIRE_LEN;

struct Store {
    key: Vec<u8>,
    /// Unix time, so waiting does not lengthen the value's life.
    expires_at: u64,
    value: Vec<u8>,
}

impl Store {
    /// The queue may grow to twice what it holds, and the request is built beside it.
    fn held(&self) -> usize {
        2 * size_of::<Self>() + self.key.capacity() + self.value.capacity() + self.request_room()
    }

    fn request_room(&self) -> usize {
        const LONGEST_FRAMING: &str =
            "*4\r\n$5\r\nSETEX\r\n$65535\r\n\r\n$20\r\n18446744073709551615\r\n$65535\r\n\r\n";
        LONGEST_FRAMING.len() + self.key.len() + self.value.len()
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

#[derive(Default)]
struct State {
    idle: Vec<Connection>,
    wanted: bool,
    reopen_at: Option<Instant>,
    stores: Vec<Store>,
    closed: bool,
}

impl State {
    fn resting(&self) -> bool {
        self.reopen_at.is_some_and(|at| Instant::now() < at)
    }
}

struct Shared {
    server: RedisServer,
    state: Mutex<State>,
    changed: Condvar,
    queued: Share,
    mean_resolve_nanos: AtomicU64,
    rejected: AtomicU64,
    dropped_writes: AtomicU64,
}

impl Shared {
    fn patience(&self) -> Duration {
        match self.mean_resolve_nanos.load(Ordering::Relaxed) {
            0 => INITIAL_TIMEOUT,
            mean => Duration::from_nanos(mean),
        }
    }

    fn idle(&self) -> Option<Connection> {
        self.state.lock_recover().idle.pop()
    }

    fn idle_or_wanted(&self) -> Option<Connection> {
        let mut state = self.state.lock_recover();
        let idle = state.idle.pop();
        if idle.is_none() && !state.wanted && !state.resting() {
            state.wanted = true;
            self.changed.notify_one();
        }
        idle
    }

    fn keep(&self, connection: Connection) {
        self.state.lock_recover().idle.push(connection);
    }

    fn next_work(&self) -> Option<(bool, Vec<Store>)> {
        let mut state = self.state.lock_recover();
        while !state.wanted && state.stores.is_empty() {
            if state.closed {
                return None;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        Some((
            std::mem::take(&mut state.wanted),
            std::mem::take(&mut state.stores),
        ))
    }

    /// The only sign of a cache that answers but stores nothing, as when out of memory.
    fn note_reply(&self, command: &str, reply: &Reply) {
        let Reply::Error(message) = reply else {
            return;
        };
        let count = self.rejected.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "cachedb.command_rejected", addr = %self.server, command = command, count = count, reply = %message, "Shared cache server rejected a command; the cache is not being shared");
        }
    }

    fn note_unavailable(&self, error: &Error) {
        if error.kind() == ErrorKind::PermissionDenied {
            onetdns_core::warn!(event = "cachedb.credentials_rejected", addr = %self.server, error = %error, "Shared cache rejected the configured user name or password; skipping it for now. Queries are still answered but the cache is not shared");
        } else {
            onetdns_core::warn!(event = "cachedb.unavailable", addr = %self.server, error = %error, "Cannot use the shared cache; skipping it for now. Queries are still answered but the cache is not shared");
        }
    }

    fn note_write_dropped(&self) {
        let count = self.dropped_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            onetdns_core::warn!(event = "cachedb.write_dropped", addr = %self.server, count = count, "Shared cache write queue is full, so an answer was not shared; the shared cache accepts writes more slowly than this server produces them");
        }
    }
}

pub struct RedisClient {
    shared: Arc<Shared>,
}

impl RedisClient {
    pub fn start(options: RedisOptions) -> std::io::Result<Self> {
        Self::within(options, Holder::SharedCacheWrites.budget().clone())
    }

    fn within(options: RedisOptions, budget: Arc<Budget>) -> std::io::Result<Self> {
        let RedisOptions { server, tls, auth } = options;
        let shared = Arc::new(Shared {
            server,
            state: Mutex::new(State {
                wanted: true,
                ..State::default()
            }),
            changed: Condvar::new(),
            queued: Share::new(budget),
            mean_resolve_nanos: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            dropped_writes: AtomicU64::new(0),
        });
        let worker = Worker::new(Arc::clone(&shared), tls, auth);
        std::thread::Builder::new()
            .name("onetdns-cachedb".into())
            .spawn(move || worker.run())?;
        Ok(RedisClient { shared })
    }

    pub fn server(&self) -> &RedisServer {
        &self.shared.server
    }

    /// Smoothed as RFC 6298 does a round trip.
    pub fn note_resolved(&self, took: Duration) {
        let took = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX);
        let mean = match self.shared.mean_resolve_nanos.load(Ordering::Relaxed) {
            0 => took,
            mean => mean - mean / 8 + took / 8,
        };
        self.shared
            .mean_resolve_nanos
            .store(mean, Ordering::Relaxed);
    }

    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let deadline = Instant::now() + self.shared.patience();
        while let Some(mut connection) = self.shared.idle_or_wanted() {
            connection.set_deadline(deadline);
            match ask(&mut connection, &[b"GET", key]) {
                Ok(reply) => {
                    self.shared.keep(connection);
                    self.shared.note_reply("GET", &reply);
                    return match reply {
                        Reply::Value(value) => Some(value),
                        _ => None,
                    };
                }
                Err(error) if error.kind() == ErrorKind::TimedOut => return None,
                Err(_) => {}
            }
        }
        None
    }

    pub fn setex(&self, key: Vec<u8>, secs: u64, value: Vec<u8>) {
        let store = Store {
            key,
            expires_at: onetdns_core::unix_now().saturating_add(secs.max(1)),
            value,
        };
        let mut state = self.shared.state.lock_recover();
        if state.idle.is_empty() && state.resting() {
            return;
        }
        if !self.shared.queued.resize(0, store.held()) {
            drop(state);
            return self.shared.note_write_dropped();
        }
        state.stores.push(store);
        self.shared.changed.notify_one();
    }
}

impl Drop for RedisClient {
    fn drop(&mut self) {
        self.shared.state.lock_recover().closed = true;
        self.shared.changed.notify_one();
    }
}

struct Worker {
    shared: Arc<Shared>,
    tls: Option<ClientConfig>,
    auth: Option<RedisAuth>,
    found: Option<SocketAddr>,
}

impl Worker {
    fn new(shared: Arc<Shared>, tls: Option<RedisTls>, auth: Option<RedisAuth>) -> Self {
        let tls = tls.map(|tls| ClientConfig {
            server_name: tls.server_name,
            roots: Some(tls.roots),
            ..Default::default()
        });
        Worker {
            found: shared.server.address(),
            shared,
            tls,
            auth,
        }
    }

    fn run(mut self) {
        while let Some((wanted, stores)) = self.shared.next_work() {
            if wanted {
                if let Some(connection) = self.open() {
                    self.shared.keep(connection);
                }
            }
            if !stores.is_empty() {
                self.send(stores);
            }
        }
    }

    fn send(&mut self, stores: Vec<Store>) {
        let held = stores.iter().map(Store::held).sum();
        let count = stores.len();
        let mut request = Vec::with_capacity(stores.iter().map(Store::request_room).sum());
        for store in stores {
            store.append_to(&mut request);
        }
        self.deliver(&request, count);
        self.shared.queued.resize(held, 0);
    }

    fn deliver(&mut self, stores: &[u8], count: usize) {
        while let Some(mut connection) = self.shared.idle() {
            match self.exchange(&mut connection, stores, count) {
                Ok(()) => return self.shared.keep(connection),
                Err(error) if error.kind() == ErrorKind::TimedOut => return,
                Err(_) => {}
            }
        }
        if let Some(mut connection) = self.open() {
            if self.exchange(&mut connection, stores, count).is_ok() {
                self.shared.keep(connection);
            }
        }
    }

    fn exchange(
        &self,
        connection: &mut Connection,
        stores: &[u8],
        count: usize,
    ) -> std::io::Result<()> {
        for record in stores.chunks(MAX_FRAGMENT) {
            connection.set_deadline(Instant::now() + SUSPECT_AFTER);
            connection.write_all(record)?;
        }
        connection.flush()?;
        for _ in 0..count {
            connection.set_deadline(Instant::now() + SUSPECT_AFTER);
            self.shared.note_reply("SETEX", &read_reply(connection)?);
        }
        Ok(())
    }

    fn open(&mut self) -> Option<Connection> {
        if self.shared.state.lock_recover().resting() {
            return None;
        }
        let error = match self.connect() {
            Ok(connection) => {
                if self.shared.state.lock_recover().reopen_at.take().is_some() {
                    onetdns_core::info!(event = "cachedb.recovered", addr = %self.shared.server, "Shared cache is answering again; resumed using it");
                }
                return Some(connection);
            }
            Err(error) if error.kind() == ErrorKind::QuotaExceeded => return None,
            Err(error) => error,
        };
        self.found = self.shared.server.address();
        let reopen_at = Instant::now() + INITIAL_TIMEOUT;
        let failed_before = {
            let mut state = self.shared.state.lock_recover();
            state.reopen_at.replace(reopen_at).is_some()
        };
        if !failed_before {
            self.shared.note_unavailable(&error);
        }
        None
    }

    fn connect(&mut self) -> std::io::Result<Connection> {
        let deadline = Instant::now() + SUSPECT_AFTER;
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
                    Error::new(
                        ErrorKind::InvalidData,
                        format!("TLS handshake with the shared cache failed: {error}"),
                    )
                })?;
                Connection::Tls(Box::new(TlsStream::new(session, tcp)))
            }
        };
        if let Some(auth) = &self.auth {
            authenticate(&mut connection, auth)?;
        }
        self.try_out(&mut connection)?;
        Ok(connection)
    }

    fn try_out(&self, connection: &mut Connection) -> std::io::Result<()> {
        connection.set_deadline(Instant::now() + self.shared.patience());
        match ask(connection, &[b"GET", SHARED_KEY_PREFIX.as_bytes()]) {
            Ok(Reply::Error(message)) => Err(Error::other(format!(
                "The shared cache rejected a lookup: {message}"
            ))),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == ErrorKind::TimedOut => Err(Error::new(
                ErrorKind::TimedOut,
                "The shared cache takes longer to answer than resolving does",
            )),
            Err(error) => Err(error),
        }
    }

    fn locate(&mut self, deadline: Instant) -> std::io::Result<SocketAddr> {
        if let Some(addr) = self.found {
            return Ok(addr);
        }
        let server = &self.shared.server;
        let (ip, _ttl) = onetdns_forward::resolve_via_bootstrap(
            &server.host,
            &server.bootstrap,
            time_left(deadline)?,
        )
        .ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!(
                    "Could not resolve {} through the bootstrap servers",
                    server.host
                ),
            )
        })?;
        let addr = SocketAddr::new(ip, server.port);
        self.found = Some(addr);
        Ok(addr)
    }
}

fn authenticate(connection: &mut Connection, auth: &RedisAuth) -> std::io::Result<()> {
    let password = auth.password.as_bytes();
    let reply = match &auth.username {
        Some(username) => ask(connection, &[b"AUTH", username.as_bytes(), password]),
        None => ask(connection, &[b"AUTH", password]),
    }?;
    match reply {
        Reply::Done => Ok(()),
        Reply::Error(message) => Err(Error::new(
            ErrorKind::PermissionDenied,
            format!("The shared cache rejected the credentials: {message}"),
        )),
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

enum Reply {
    Done,
    Value(Vec<u8>),
    Missing,
    Error(String),
}

/// Sized up front: a growing buffer would leave unwiped copies of the password.
fn ask<S: Read + Write>(stream: &mut S, args: &[&[u8]]) -> std::io::Result<Reply> {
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
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while line.len() < LONGEST_SHARED_VALUE {
        stream.read_exact(&mut byte)?;
        match (byte[0], line.last()) {
            (b'\n', Some(b'\r')) => {
                line.pop();
                return Ok(line);
            }
            (byte, _) => line.push(byte),
        }
    }
    Err(ErrorKind::InvalidData.into())
}

fn read_reply<R: Read>(stream: &mut R) -> std::io::Result<Reply> {
    let line = read_line(stream)?;
    match line.split_first() {
        Some((b'+', _)) => Ok(Reply::Done),
        Some((b'-', text)) => Ok(Reply::Error(String::from_utf8_lossy(text).into_owned())),
        Some((b'$', b"-1")) => Ok(Reply::Missing),
        Some((b'$', length)) => {
            let length = std::str::from_utf8(length)
                .ok()
                .and_then(|length| length.parse::<usize>().ok())
                .filter(|length| *length <= LONGEST_SHARED_VALUE)
                .ok_or(ErrorKind::InvalidData)?;
            let mut value = vec![0u8; length];
            stream.read_exact(&mut value)?;
            let mut end = [0u8; 2];
            stream.read_exact(&mut end)?;
            if end != *b"\r\n" {
                return Err(ErrorKind::InvalidData.into());
            }
            Ok(Reply::Value(value))
        }
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

#[cfg(any(test, feature = "testing"))]
#[path = "../../tests/unit/cache/redis/testing.rs"]
pub mod testing;

pub fn trusted_roots(ca: Option<&Path>) -> Result<Arc<TrustStore>, String> {
    let Some(path) = ca else {
        return Ok(TrustStore::system().clone());
    };
    let pem = read_regular(path).map_err(|error| {
        format!(
            "Could not read the shared cache TLS CA file ({}): {error}",
            path.display()
        )
    })?;
    let roots = TrustStore::try_from_pem(&pem).map_err(|error| {
        format!(
            "The shared cache TLS CA file contains a corrupted or unsupported certificate: {error}"
        )
    })?;
    Ok(Arc::new(roots))
}

#[cfg(test)]
#[path = "../../tests/unit/cache/redis.rs"]
mod tests;
