//! Forwarding to upstreams over plain and encrypted transports. Each transport has its own module
//! (doh, dot, doq, doh3); this file handles upstream selection, single-flight, socket pools, and
//! stats.
//!
//! Never pass an upstream's AD bit through: that would vouch to clients for DNSSEC authenticity
//! this server did not check.

mod authority_query;
mod dnscrypt;
mod doh;
mod doh3;
mod doq;
mod dot;
pub mod odoh;
pub mod ohttp;
mod opportunistic;
mod quicdrive;
mod socks5;
mod tcp_query;

pub use authority_query::{wait_any, AuthorityQuery};
pub use socks5::Socks5Proxy;
use tcp_query::{tcp_exchange, TcpExchange};

pub use opportunistic::{encrypted_servers, EncryptedRoute, Encryption, OpportunisticEncryption};

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::{Hashed, HashedMap, Sharded};
pub use onetdns_proto::Message;
use onetdns_proto::{Name, RData, RecordType, ResponseCode};
pub use onetdns_tls::TrustStore;

type QuerySource = (Option<std::net::Ipv4Addr>, Option<std::net::Ipv6Addr>);

/// Source addresses for upstream sockets, from config.
static QUERY_SRC: std::sync::LazyLock<onetdns_core::SnapshotCell<QuerySource>> =
    std::sync::LazyLock::new(|| onetdns_core::SnapshotCell::from_pointee((None, None)));

/// Single-flight key: destination server, transport, and normalized query wire, with the
/// transaction ID cleared and, when configured, the question name's case folded. Otherwise the same
/// query would get a new key every time and single-flight would group nothing. The transport is
/// part of it so a plaintext retry does not wait on the encrypted exchange it falls back from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AuthorityQueryKey {
    server: SocketAddr,

    transport: AuthorityTransport,

    normalized_wire: Arc<[u8]>,
}

impl AuthorityQueryKey {
    /// From the encoded query, falling back to the message; None when the query is not grouped.
    fn for_flight(
        server: SocketAddr,
        transport: AuthorityTransport,
        wire: &[u8],
        request: &Message,
        normalize_question_case: bool,
    ) -> Option<Hashed<Self>> {
        let key = Self::from_wire(server, transport, wire, normalize_question_case)
            .or_else(|| Self::from_request(server, transport, request, normalize_question_case))?;
        Some(authority_flights().hashed(key))
    }

    /// `normalize_question_case` folds case for 0x20 encoding. None when the key material exceeds
    /// the limit; that query is not grouped.
    fn from_wire(
        server: SocketAddr,
        transport: AuthorityTransport,
        wire: &[u8],
        normalize_question_case: bool,
    ) -> Option<Self> {
        if wire.len() < 12 || wire.len() > MAX_AUTHORITY_FLIGHT_KEY_BYTES {
            return None;
        }
        if wire[4] != 0 || wire[5] != 1 {
            return None;
        }
        let mut normalized_wire: Arc<[u8]> = wire.into();
        let normalized = Arc::get_mut(&mut normalized_wire)?;
        normalized[0] = 0;
        normalized[1] = 0;
        if normalize_question_case {
            let mut i = 12;
            loop {
                let len = usize::from(*normalized.get(i)?);
                if len == 0 {
                    break;
                }

                if len & 0xC0 != 0 {
                    return None;
                }
                let end = i + 1 + len;
                for b in normalized.get_mut(i + 1..end)? {
                    b.make_ascii_lowercase();
                }
                i = end;
            }
        }
        Some(Self {
            server,
            transport,
            normalized_wire,
        })
    }

    fn from_request(
        server: SocketAddr,
        transport: AuthorityTransport,
        request: &Message,
        normalize_question_case: bool,
    ) -> Option<Self> {
        request.questions.first()?;
        let mut normalized = request.clone();
        normalized.header.id = 0;
        if normalize_question_case {
            for question in &mut normalized.questions {
                let labels = question
                    .name
                    .labels()
                    .iter()
                    .map(|label| label.iter().map(u8::to_ascii_lowercase).collect())
                    .collect();
                question.name = Name::from_labels(labels).ok()?;
            }
        }
        let normalized_wire = normalized.try_encode().ok()?;
        if normalized_wire.len() > MAX_AUTHORITY_FLIGHT_KEY_BYTES {
            return None;
        }
        Some(Self {
            server,
            transport,
            normalized_wire: normalized_wire.into(),
        })
    }
}

/// One upstream exchange in progress; later requests for the same query wait on it. Sending each
/// concurrent request for a name upstream would pass this server's load straight to the upstream
/// when the cache is cold, so one goes out and the result is shared.
struct AuthorityFlight {
    state: Mutex<FlightState>,
    ready: Condvar,

    /// No notify when 0.
    waiters: AtomicUsize,

    /// So the leader never waits on itself.
    leader_thread: std::thread::ThreadId,
}

#[derive(Default)]
struct FlightState {
    result: Option<Result<Message, ForwardError>>,

    /// Wake sockets of threads waiting without blocking; see `AuthorityQuery`.
    wakes: Vec<SocketAddr>,
}

/// Threads one flight wakes at most; past it a thread sends its own query.
const MAX_FLIGHT_WAKES: usize = 64;

impl AuthorityFlight {
    fn new() -> Self {
        Self {
            state: Mutex::new(FlightState::default()),
            ready: Condvar::new(),
            waiters: AtomicUsize::new(0),
            leader_thread: std::thread::current().id(),
        }
    }

    /// Gives up after `timeout`, so a stalled leader does not stall its followers.
    fn wait(&self, timeout: Duration) -> Result<Message, ForwardError> {
        let deadline = deadline_after(timeout);
        let mut state = self.lock();
        loop {
            if let Some(completed) = state.result.as_ref() {
                return completed.clone();
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ForwardError::Timeout);
            }
            let (next, wait) = self
                .ready
                .wait_timeout(state, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state = next;
            if wait.timed_out() && state.result.is_none() {
                return Err(ForwardError::Timeout);
            }
        }
    }

    fn complete(&self, result: Result<Message, ForwardError>) {
        let wakes = {
            let mut state = self.lock();
            state.result = Some(result);
            std::mem::take(&mut state.wakes)
        };
        if self.waiters.load(Ordering::SeqCst) > 0 {
            self.ready.notify_all();
        }
        for wake in wakes {
            onetdns_core::poll::ring(wake);
        }
    }

    fn result(&self) -> Option<Result<Message, ForwardError>> {
        self.lock().result.clone()
    }

    /// Has `wake` rung on completion. False only when too many threads already watch.
    fn watch(&self, wake: SocketAddr) -> bool {
        let mut state = self.lock();
        if state.result.is_some() {
            return true;
        }
        if state.wakes.len() >= MAX_FLIGHT_WAKES {
            return false;
        }
        state.wakes.push(wake);
        true
    }

    fn unwatch(&self, wake: SocketAddr) {
        self.lock().wakes.retain(|watching| *watching != wake);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FlightState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Ends a flight this thread led and hands its result to whoever joined it.
fn settle_authority_flight(
    key: &Hashed<AuthorityQueryKey>,
    flight: &AuthorityFlight,
    result: &Result<Message, ForwardError>,
) {
    authority_flights().lock_for(key).map.remove(key);
    if flight.waiters.load(Ordering::SeqCst) > 0 {
        flight.complete(result.clone());
    }
}

static AUTHORITY_FLIGHTS: OnceLock<Sharded<AuthorityFlights>> = OnceLock::new();
/// Past this, new queries go out ungrouped.
const MAX_AUTHORITY_FLIGHTS: usize = 1024;

/// Keeps large queries from bloating the key map.
const MAX_AUTHORITY_FLIGHT_KEY_BYTES: usize = 4_096;

thread_local! {

    /// Reused per thread instead of allocated per query.
    static UDP_RECV_BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; 65_535]);

    static UDP_SOCKET_POOL: RefCell<HashMap<SocketAddr, UdpSocketPool>> =
        RefCell::new(HashMap::new());
}

const UDP_SOCKET_POOL_SIZE: usize = 16;

/// Sockets kept by every thread's pool together. Each is a file descriptor and the threads that
/// exchange are many, so past the limit a socket serves one exchange and is closed.
static UDP_SOCKETS_KEPT: AtomicUsize = AtomicUsize::new(0);

/// A quarter of the descriptor limit, leaving the rest to listeners and connections.
fn udp_sockets_kept_max() -> usize {
    onetdns_core::udp::descriptor_limit() / 4
}

/// Counts one more, unless `count` is already at `max`.
fn reserve_within(count: &AtomicUsize, max: usize) -> bool {
    count
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < max).then_some(n + 1)
        })
        .is_ok()
}

/// Source port randomization is one leg of the cache poisoning defense. Reusing a socket
/// indefinitely exposes one port for long and weakens it, so sockets are reopened after this many
/// uses.
const UDP_SOCKET_POOL_MAX_USES: u32 = 16;

struct PooledUdpSocket {
    sock: UdpSocket,
    uses: u32,

    /// The receive timeout currently set.
    rcv_timeout: Option<Duration>,

    nonblocking: bool,

    /// Counted by this thread's pool and `UDP_SOCKETS_KEPT`; otherwise closed after one exchange.
    kept: bool,
}

/// Resetting the timeout each time costs a system call per socket; skip it when the cached value is
/// close to the time left.
fn rcv_timeout_reusable(cached: Option<Duration>, remaining: Duration) -> bool {
    match cached {
        Some(cached) => {
            cached <= remaining && remaining.saturating_sub(cached) <= Duration::from_millis(1)
        }
        None => false,
    }
}

#[derive(Default)]
/// Thread-local, so no locks.
struct UdpSocketPool {
    idle: Vec<PooledUdpSocket>,
    owned: usize,
}

impl Drop for UdpSocketPool {
    fn drop(&mut self) {
        UDP_SOCKETS_KEPT.fetch_sub(self.owned, Ordering::Relaxed);
    }
}

/// In the mode asked for; a socket is switched only when its last user wanted the other.
fn take_pooled_udp_socket(bind: SocketAddr, nonblocking: bool) -> std::io::Result<PooledUdpSocket> {
    let mut socket = pooled_udp_socket(bind)?;
    if socket.nonblocking != nonblocking {
        if let Err(error) = socket.sock.set_nonblocking(nonblocking) {
            discard_pooled_udp_socket(bind, socket);
            return Err(error);
        }
        socket.nonblocking = nonblocking;
    }
    Ok(socket)
}

fn pooled_udp_socket(bind: SocketAddr) -> std::io::Result<PooledUdpSocket> {
    let reused = UDP_SOCKET_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let entry = pool.entry(bind).or_default();
        loop {
            // Grows to its full size first, so queries spread over distinct ports.
            let growing = entry.owned < UDP_SOCKET_POOL_SIZE
                && UDP_SOCKETS_KEPT.load(Ordering::Relaxed) < udp_sockets_kept_max();
            if growing || entry.idle.is_empty() {
                return None;
            }
            let index = u64::from_le_bytes(onetdns_core::ephemeral_random_array::<8>()) as usize
                % entry.idle.len();
            let mut picked = entry.idle.swap_remove(index);
            if picked.uses < UDP_SOCKET_POOL_MAX_USES {
                picked.uses += 1;
                return Some(picked);
            }
            entry.owned -= 1;
            UDP_SOCKETS_KEPT.fetch_sub(1, Ordering::Relaxed);
        }
    });
    if let Some(socket) = reused {
        return Ok(socket);
    }
    let sock = onetdns_core::udp::bind(bind)?;
    let kept = UDP_SOCKET_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let entry = pool.entry(bind).or_default();
        let kept = entry.owned < UDP_SOCKET_POOL_SIZE
            && reserve_within(&UDP_SOCKETS_KEPT, udp_sockets_kept_max());
        entry.owned += usize::from(kept);
        kept
    });
    Ok(PooledUdpSocket {
        sock,
        uses: 1,
        rcv_timeout: None,
        nonblocking: false,
        kept,
    })
}

/// Closes it past the use limit, and when it is not kept.
fn return_pooled_udp_socket(bind: SocketAddr, socket: PooledUdpSocket) {
    if !socket.kept {
        return;
    }
    UDP_SOCKET_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let entry = pool.entry(bind).or_default();
        if entry.idle.len() < UDP_SOCKET_POOL_SIZE {
            entry.idle.push(socket);
        } else {
            entry.owned = entry.owned.saturating_sub(1);
            UDP_SOCKETS_KEPT.fetch_sub(1, Ordering::Relaxed);
        }
    });
}

/// Called on a suspected spoofed response: the attacker already knows that port, and reusing it
/// would send the next query from it too.
fn discard_pooled_udp_socket(bind: SocketAddr, mut socket: PooledUdpSocket) {
    unpool_udp_socket(bind, &mut socket);
}

/// Takes the socket off this thread's pool; it is then closed or handed to another thread.
fn unpool_udp_socket(bind: SocketAddr, socket: &mut PooledUdpSocket) {
    if !std::mem::take(&mut socket.kept) {
        return;
    }
    UDP_SOCKET_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        let entry = pool.entry(bind).or_default();
        entry.owned = entry.owned.saturating_sub(1);
    });
    UDP_SOCKETS_KEPT.fetch_sub(1, Ordering::Relaxed);
}

/// One shard of the authority queries in flight.
struct AuthorityFlights {
    /// This shard's part of `MAX_AUTHORITY_FLIGHTS`.
    cap: usize,
    map: HashedMap<AuthorityQueryKey, Arc<AuthorityFlight>>,
}

fn authority_flights() -> &'static Sharded<AuthorityFlights> {
    AUTHORITY_FLIGHTS.get_or_init(|| {
        Sharded::new(MAX_AUTHORITY_FLIGHTS, |cap| AuthorityFlights {
            cap,
            map: HashedMap::default(),
        })
    })
}

/// Returns whether this request leads; the leader sends upstream and fills the result, others wait.
fn acquire_authority_flight(
    flights: &mut AuthorityFlights,
    key: &Hashed<AuthorityQueryKey>,
) -> Option<(Arc<AuthorityFlight>, bool)> {
    if let Some(existing) = flights.map.get(key) {
        if existing.leader_thread == std::thread::current().id() {
            return None;
        }
        existing.waiters.fetch_add(1, Ordering::SeqCst);
        return Some((existing.clone(), false));
    }
    if flights.map.len() >= flights.cap {
        return None;
    }
    let flight = Arc::new(AuthorityFlight::new());
    flights.map.insert(key.clone(), flight.clone());
    Some((flight, true))
}

/// Pins the route on multihomed hosts.
pub fn set_query_source(v4: Option<std::net::Ipv4Addr>, v6: Option<std::net::Ipv6Addr>) {
    QUERY_SRC.store(Arc::new((v4, v6)));
}

/// Matches the destination's family; port 0.
fn pick_bind(
    upstream: SocketAddr,
    v4: Option<std::net::Ipv4Addr>,
    v6: Option<std::net::Ipv6Addr>,
) -> SocketAddr {
    if upstream.is_ipv4() {
        (v4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED), 0).into()
    } else {
        (v6.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED), 0).into()
    }
}

pub fn outgoing_bind(upstream: SocketAddr) -> SocketAddr {
    let (v4, v6) = *QUERY_SRC.load();
    pick_bind(upstream, v4, v6)
}

pub(crate) use onetdns_core::tcp::DeadlineTcp;

/// All TCP connections in this crate go through here: DeadlineTcp::connect picks no source address
/// and would ignore query_source.
pub(crate) fn connect_upstream(
    addr: SocketAddr,
    deadline: Instant,
) -> std::io::Result<DeadlineTcp> {
    let left = onetdns_core::tcp::time_left(deadline)?;
    let stream = onetdns_core::tcp::connect_from(addr, outgoing_bind(addr), left)?;
    // With Nagle on, a query written while the previous one is unacknowledged waits for the
    // server's delayed ACK.
    let _ = stream.set_nodelay(true);
    Ok(DeadlineTcp::new(stream, deadline))
}

/// The TCP connection a DoT or DoH upstream runs over.
pub(crate) fn connect_stream(
    endpoint: &Endpoint,
    deadline: Instant,
) -> Result<DeadlineTcp, ForwardError> {
    match endpoint {
        Endpoint::Direct(addr) => connect_upstream(*addr, deadline).map_err(io_err),
        Endpoint::Socks5 { proxy, host, port } => socks5::connect(proxy, host, *port, deadline),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strategy {
    /// Tries in order, so the first upstream is effectively primary.
    #[default]
    Sequential,

    RoundRobin,

    /// Picks by observed latency and success rate.
    QueryStatistics,

    /// Sends to several at once and takes the fastest answer: lower latency, more upstream load.
    Parallel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Udp,

    Tcp,

    Dot {
        server_name: String,
    },

    Doh {
        server_name: String,
        path: String,
    },

    Doq {
        server_name: String,
    },

    Doh3 {
        server_name: String,
        path: String,
    },

    /// Certificates are fetched as TXT records of `provider_name` and must be signed by
    /// `public_key`. With a `relay`, everything goes through that Anonymized DNSCrypt relay.
    Dnscrypt {
        provider_name: String,
        public_key: [u8; 32],
        relay: Option<SocketAddr>,
    },

    /// Oblivious DoH through the proxy at the upstream's address. `path` already names the target
    /// in `targethost` and `targetpath`; the target's key config comes from `target_addr`, checked
    /// against `target_name`.
    Odoh {
        server_name: String,
        path: String,
        target_name: String,
        target_addr: SocketAddr,
    },

    /// Oblivious HTTP through the relay resource at the upstream's address and `path`, to the
    /// gateway at `target_host` that answers DoH at `target_path`. The gateway's key config comes
    /// from `target_addr`, checked against `target_name`.
    Ohttp {
        server_name: String,
        path: String,
        target_host: String,
        target_path: String,
        target_name: String,
        target_addr: SocketAddr,
    },
}

/// Where an upstream's connections go.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Direct(SocketAddr),
    /// Through a SOCKS5 proxy, which opens the connection and resolves `host` when it is a name.
    /// Only DoT and DoH run over it; the proxy carries TCP only.
    Socks5 {
        proxy: Arc<Socks5Proxy>,
        host: String,
        port: u16,
    },
}

impl std::fmt::Display for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Endpoint::Direct(addr) => write!(f, "{addr}"),
            Endpoint::Socks5 { proxy, host, port } => {
                write!(f, "{} via {proxy}", socks5::host_port(host, *port))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub endpoint: Endpoint,
    pub transport: Transport,
}

impl Upstream {
    pub fn udp(addr: SocketAddr) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Udp,
        }
    }

    pub fn tcp(addr: SocketAddr) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Tcp,
        }
    }

    /// `server_name` is the name the certificate is checked against.
    pub fn dot(addr: SocketAddr, server_name: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Dot {
                server_name: server_name.into(),
            },
        }
    }

    /// DoT through `proxy`, which is given `host` as written.
    pub fn dot_via(
        proxy: Arc<Socks5Proxy>,
        host: impl Into<String>,
        port: u16,
        server_name: impl Into<String>,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Socks5 {
                proxy,
                host: host.into(),
                port,
            },
            transport: Transport::Dot {
                server_name: server_name.into(),
            },
        }
    }

    pub fn doh(addr: SocketAddr, server_name: impl Into<String>, path: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Doh {
                server_name: server_name.into(),
                path: path.into(),
            },
        }
    }

    /// DoH through `proxy`, which is given `host` as written.
    pub fn doh_via(
        proxy: Arc<Socks5Proxy>,
        host: impl Into<String>,
        port: u16,
        server_name: impl Into<String>,
        path: impl Into<String>,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Socks5 {
                proxy,
                host: host.into(),
                port,
            },
            transport: Transport::Doh {
                server_name: server_name.into(),
                path: path.into(),
            },
        }
    }

    pub fn doq(addr: SocketAddr, server_name: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Doq {
                server_name: server_name.into(),
            },
        }
    }

    /// Transport and address, for logs and stats.
    pub fn label(&self) -> String {
        match &self.transport {
            Transport::Udp => self.endpoint.to_string(),
            Transport::Tcp => format!("tcp://{}", self.endpoint),
            Transport::Dot { server_name } => format!("tls://{server_name}"),
            Transport::Doh { server_name, path } => format!("https://{server_name}{path}"),
            Transport::Doq { server_name } => format!("quic://{server_name}"),
            Transport::Doh3 { server_name, path } => format!("h3://{server_name}{path}"),
            Transport::Dnscrypt {
                provider_name,
                relay,
                ..
            } => match relay {
                Some(relay) => format!("dnscrypt://{provider_name} via {relay}"),
                None => format!("dnscrypt://{provider_name}"),
            },
            Transport::Odoh {
                server_name, path, ..
            } => format!("odoh://{server_name}{path}"),
            Transport::Ohttp {
                server_name,
                path,
                target_host,
                target_path,
                ..
            } => format!(
                "ohttp://{server_name}{path}?targethost={target_host}&targetpath={target_path}"
            ),
        }
    }

    pub fn dnscrypt(
        addr: SocketAddr,
        provider_name: impl Into<String>,
        public_key: [u8; 32],
        relay: Option<SocketAddr>,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Dnscrypt {
                provider_name: provider_name.into(),
                public_key,
                relay,
            },
        }
    }

    /// `path` is from `odoh::proxy_request_path`.
    pub fn odoh(
        proxy: SocketAddr,
        server_name: impl Into<String>,
        path: impl Into<String>,
        target_name: impl Into<String>,
        target_addr: SocketAddr,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(proxy),
            transport: Transport::Odoh {
                server_name: server_name.into(),
                path: path.into(),
                target_name: target_name.into(),
                target_addr,
            },
        }
    }

    pub fn ohttp(
        relay: SocketAddr,
        server_name: impl Into<String>,
        path: impl Into<String>,
        target_host: impl Into<String>,
        target_path: impl Into<String>,
        target_name: impl Into<String>,
        target_addr: SocketAddr,
    ) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(relay),
            transport: Transport::Ohttp {
                server_name: server_name.into(),
                path: path.into(),
                target_host: target_host.into(),
                target_path: target_path.into(),
                target_name: target_name.into(),
                target_addr,
            },
        }
    }

    pub fn doh3(addr: SocketAddr, server_name: impl Into<String>, path: impl Into<String>) -> Self {
        Upstream {
            endpoint: Endpoint::Direct(addr),
            transport: Transport::Doh3 {
                server_name: server_name.into(),
                path: path.into(),
            },
        }
    }
}

/// Where the last response came from, for the query log.
pub enum ResponseSource {
    Cache,
    Label(SourceLabel),
    /// Defers building the string.
    Addr(SocketAddr),
}

impl std::fmt::Display for ResponseSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResponseSource::Cache => f.write_str("cache"),
            ResponseSource::Label(label) => f.write_str(label),
            ResponseSource::Addr(addr) => addr.fmt(f),
        }
    }
}

/// Dropping it gives the buffer back to the thread, so noting the next label does not allocate.
pub struct SourceLabel(String);

impl std::ops::Deref for SourceLabel {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl Drop for SourceLabel {
    fn drop(&mut self) {
        let buffer = std::mem::take(&mut self.0);
        // Fails only while the thread exits; the buffer is then freed.
        let _ = SPARE_LABEL.try_with(|spare| spare.set(buffer));
    }
}

thread_local! {
    static LAST_SOURCE: std::cell::RefCell<Option<ResponseSource>> =
        const { std::cell::RefCell::new(None) };
    static SPARE_LABEL: std::cell::Cell<String> = const { std::cell::Cell::new(String::new()) };
}

/// The query log takes it after handling.
pub fn note_response_source(label: &str) {
    let mut buffer = SPARE_LABEL.take();
    buffer.clear();
    buffer.push_str(label);
    LAST_SOURCE.set(Some(ResponseSource::Label(SourceLabel(buffer))));
}

pub fn note_cache_hit() {
    LAST_SOURCE.set(Some(ResponseSource::Cache));
}

fn note_response_addr(addr: SocketAddr) {
    LAST_SOURCE.set(Some(ResponseSource::Addr(addr)));
}

/// Takes and clears it.
pub fn take_response_source() -> Option<ResponseSource> {
    LAST_SOURCE.take()
}

/// So a previous query's source does not leak into the next log.
pub fn clear_response_source() {
    LAST_SOURCE.set(None);
}

/// Read once and shared by every TLS upstream.
fn system_trust() -> Arc<TrustStore> {
    static S: OnceLock<Arc<TrustStore>> = OnceLock::new();
    S.get_or_init(|| Arc::new(TrustStore::system())).clone()
}

type RevocationHook = Arc<dyn Fn(&[onetdns_tls::X509], &str) -> Result<(), String> + Send + Sync>;

/// Ties the connection cache to the trust store and revocation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TlsCacheScope {
    /// Identifies the trust store contents.
    trust: [u8; 32],
    /// Bumped whenever the revocation hook changes.
    revocation_generation: u64,
}

struct RevocationPolicy {
    hook: Option<RevocationHook>,
    generation: u64,
}

/// Per thread in tests, so a hook one test installs does not reach the exchanges of tests running
/// beside it.
fn with_revocation_policy<R>(f: impl FnOnce(&mut RevocationPolicy) -> R) -> R {
    const UNSET: RevocationPolicy = RevocationPolicy {
        hook: None,
        generation: 0,
    };
    #[cfg(not(test))]
    {
        static POLICY: Mutex<RevocationPolicy> = Mutex::new(UNSET);
        f(&mut POLICY.lock().unwrap_or_else(|error| error.into_inner()))
    }
    #[cfg(test)]
    {
        thread_local! {
            static POLICY: std::cell::RefCell<RevocationPolicy> =
                const { std::cell::RefCell::new(UNSET) };
        }
        POLICY.with(|policy| f(&mut policy.borrow_mut()))
    }
}

fn tls_cache_scope(trust: &TrustStore) -> TlsCacheScope {
    TlsCacheScope {
        trust: trust.cache_key(),
        revocation_generation: with_revocation_policy(|policy| {
            policy.hook.as_ref().map_or(0, |_| policy.generation)
        }),
    }
}

#[cfg(test)]
/// TLS-over-TCP upstream that reports its first read after the handshake, to see how the client
/// ended the connection: PeerAlert when it sent a fatal alert, another error when it closed without
/// one. Returns the server address, a trust store that trusts only the dns.test certificate, and a
/// receiver of each connection's first read.
fn tls_first_read_recorder(
    alpn: &[u8],
) -> (
    SocketAddr,
    Arc<onetdns_tls::TrustStore>,
    std::sync::mpsc::Receiver<Result<Vec<u8>, onetdns_tls::TlsError>>,
) {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
    let cert_der = ck.cert.der().to_vec();
    let trust = Arc::new(onetdns_tls::TrustStore::from_ders([cert_der.as_slice()]));
    let (sign_scheme, sign) =
        onetdns_tls::signer_from_pkcs8_der(&ck.key_pair.serialize_der()).unwrap();
    let cfg = onetdns_tls::ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme,
        sign,
        alpn: vec![alpn.to_vec()],
        client_ca: None,
        resumption: None,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (reads, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let Ok(mut conn) = onetdns_tls::server_handshake(&mut stream, &cfg) else {
                continue;
            };
            if reads.send(conn.read_app(&mut stream)).is_err() {
                return;
            }
        }
    });
    (addr, trust, received)
}

/// Runs right after the TLS handshake, before a query is sent, so no query goes to an upstream with
/// a revoked certificate. The hook gets the verified chain, where the certificate after the leaf is
/// the leaf's issuer.
pub fn set_revocation_hook(
    f: Box<dyn Fn(&[onetdns_tls::X509], &str) -> Result<(), String> + Send + Sync>,
) {
    with_revocation_policy(|policy| {
        policy.generation = policy
            .generation
            .checked_add(1)
            .expect("Revocation policy generations exhausted");
        policy.hook = Some(Arc::from(f));
    });
}

pub fn clear_revocation_hook() {
    with_revocation_policy(|policy| {
        policy.generation = policy
            .generation
            .checked_add(1)
            .expect("Revocation policy generations exhausted");
        policy.hook = None;
    });
}

/// Passes when no hook is installed: revocation checking is optional and enforced only when on.
pub(crate) fn check_revocation(
    verified_chain: &[onetdns_tls::X509],
    host: &str,
) -> Result<(), ForwardError> {
    let hook = with_revocation_policy(|policy| policy.hook.clone());
    if let Some(hook) = hook {
        hook(verified_chain, host)
            .map_err(|e| ForwardError::Io(format!("Certificate revocation check failed: {e}")))?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardError {
    /// No upstream left to try.
    NoUpstream,

    Timeout,

    Io(String),

    /// The response does not match the query, which may also mean spoofing.
    BadResponse,
}

impl std::fmt::Display for ForwardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ForwardError::NoUpstream => write!(f, "No upstream DNS server available"),
            ForwardError::Timeout => write!(f, "Upstream DNS server timed out"),
            ForwardError::Io(s) => write!(f, "I/O error talking to the upstream DNS server: {s}"),
            ForwardError::BadResponse => {
                write!(
                    f,
                    "Upstream DNS server sent a response that does not match the query"
                )
            }
        }
    }
}

impl std::error::Error for ForwardError {}

/// Every finished exchange writes it and every ranked query reads it, so it is atomics; a lock
/// would serialize all workers on each upstream.
#[derive(Default)]
struct UpstreamStat {
    /// Bits of an f64, weighted toward recent samples, so a slowed upstream drops in rank at once.
    ewma_ms: AtomicU64,
    /// Lowered by each success, raised by each failure.
    failures: AtomicU32,
    samples: AtomicU64,
    ok: AtomicU64,
    fail: AtomicU64,
}

/// Upstreams ranked without allocating; past this many, the ranking goes on the heap.
const RANKED_ON_STACK: usize = 16;

fn saturating_add(counter: &AtomicU64, n: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(n))
    });
}

impl UpstreamStat {
    fn ewma_ms(&self) -> f64 {
        f64::from_bits(self.ewma_ms.load(Ordering::Relaxed))
    }

    fn set_ewma_ms(&self, ms: f64) {
        self.ewma_ms.store(ms.to_bits(), Ordering::Relaxed);
    }

    /// Lower ranks first. An upstream with no samples yet goes before every measured one, in
    /// rotating order, so each gets measured.
    fn rank(&self, index: usize, upstreams: usize, probe_start: usize) -> f64 {
        if self.samples.load(Ordering::Relaxed) == 0 {
            ((index + upstreams - probe_start % upstreams) % upstreams) as f64
        } else {
            let failures = self.failures.load(Ordering::Relaxed).min(100);
            10_000.0 + self.ewma_ms() + f64::from(failures) * 250.0
        }
    }
}

/// For the dashboard and persistence.
#[derive(Debug, Clone)]
pub struct UpstreamStatReport {
    pub label: String,
    pub queries: u64,
    pub ok: u64,
    pub fail: u64,
    pub ewma_ms: f64,
}

/// Shared between the forwarder and the control plane.
#[derive(Clone)]
pub struct ForwardStats {
    labels: Vec<String>,
    stats: Arc<Vec<UpstreamStat>>,
}

impl ForwardStats {
    /// Restores saved stats, so a restart does not lose what was learned. Fills only upstreams with
    /// no samples yet; existing observations are newer.
    pub fn seed(&self, reports: &[UpstreamStatReport]) {
        for (label, stat) in self.labels.iter().zip(self.stats.iter()) {
            let Some(r) = reports.iter().find(|r| &r.label == label) else {
                continue;
            };
            if stat
                .samples
                .compare_exchange(0, r.queries, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                stat.set_ewma_ms(r.ewma_ms);
                stat.ok.store(r.ok, Ordering::Relaxed);
                stat.fail.store(r.fail, Ordering::Relaxed);
            }
        }
    }

    /// Adds counts another process observed. The latency average stays this process's when it has
    /// samples of its own, as they are newer.
    pub fn add(&self, reports: &[UpstreamStatReport]) {
        for (label, stat) in self.labels.iter().zip(self.stats.iter()) {
            let Some(r) = reports.iter().find(|r| &r.label == label) else {
                continue;
            };
            if stat.samples.load(Ordering::Relaxed) == 0 {
                stat.set_ewma_ms(r.ewma_ms);
            }
            saturating_add(&stat.samples, r.queries);
            saturating_add(&stat.ok, r.ok);
            saturating_add(&stat.fail, r.fail);
        }
    }

    pub fn snapshot(&self) -> Vec<UpstreamStatReport> {
        self.labels
            .iter()
            .zip(self.stats.iter())
            .map(|(label, stat)| UpstreamStatReport {
                label: label.clone(),
                queries: stat.samples.load(Ordering::Relaxed),
                ok: stat.ok.load(Ordering::Relaxed),
                fail: stat.fail.load(Ordering::Relaxed),
                ewma_ms: stat.ewma_ms(),
            })
            .collect()
    }
}

pub struct Forwarder {
    upstreams: Vec<Upstream>,
    /// Each upstream's [`Upstream::label`], built once since every answer notes one.
    labels: Box<[Box<str>]>,
    /// Per request.
    timeout: Duration,
    strategy: Strategy,
    rr: AtomicUsize,
    /// Upstreams tried at once under Parallel.
    parallel_limit: usize,
    /// None uses the system store.
    trust: Option<Arc<TrustStore>>,
    stats: Arc<Vec<UpstreamStat>>,
}

impl Forwarder {
    /// Plain UDP upstreams.
    pub fn new(upstreams: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self::with_upstreams(upstreams.into_iter().map(Upstream::udp).collect(), timeout)
    }

    pub fn with_upstreams(upstreams: Vec<Upstream>, timeout: Duration) -> Self {
        let stats = Arc::new(
            (0..upstreams.len())
                .map(|_| UpstreamStat::default())
                .collect::<Vec<_>>(),
        );
        Self {
            labels: upstreams.iter().map(|up| up.label().into()).collect(),
            upstreams,
            timeout,
            strategy: Strategy::Sequential,
            rr: AtomicUsize::new(0),
            parallel_limit: 0,
            trust: None,
            stats,
        }
    }

    /// The control plane reads current stats through it.
    pub fn stats_handle(&self) -> ForwardStats {
        ForwardStats {
            labels: self.labels.iter().map(|label| label.to_string()).collect(),
            stats: self.stats.clone(),
        }
    }

    pub fn with_strategy(mut self, s: Strategy) -> Self {
        self.strategy = s;
        self
    }

    /// Higher limits load upstreams more.
    pub fn with_parallel_limit(mut self, limit: usize) -> Self {
        self.parallel_limit = limit;
        self
    }

    /// Without one, the system store is used.
    pub fn with_trust(mut self, trust: Arc<TrustStore>) -> Self {
        self.trust = Some(trust);
        self
    }

    pub fn upstreams(&self) -> &[Upstream] {
        &self.upstreams
    }

    fn trust(&self) -> Arc<TrustStore> {
        self.trust.clone().unwrap_or_else(system_trust)
    }

    /// Picks a fresh outgoing transaction ID and restores the original on the response: reusing the
    /// client's ID upstream would make it predictable and spoofing easier. Clears AD: relaying an
    /// authenticity flag this server did not check would make clients take the answer as validated.
    pub fn resolve(&self, request: &Message) -> Result<Message, ForwardError> {
        let n = self.upstreams.len();
        if n == 0 {
            return Err(ForwardError::NoUpstream);
        }

        let mut wire = upstream_wire(request)?;
        let wire_id = next_id();
        wire[0..2].copy_from_slice(&wire_id.to_be_bytes());
        let deadline = deadline_after(self.timeout);

        if self.strategy == Strategy::Parallel {
            return self.resolve_parallel(request, &wire, wire_id, deadline);
        }
        if self.strategy == Strategy::QueryStatistics {
            return self.resolve_by_statistics(request, &wire, wire_id, deadline);
        }

        let start = match self.strategy {
            Strategy::RoundRobin => self.rr.fetch_add(1, Ordering::Relaxed) % n,
            _ => 0,
        };
        self.resolve_sequential(start, request, &wire, wire_id, deadline)
    }

    /// Orders upstreams by latency EWMA and consecutive failures. Failing upstreams sink but are
    /// never excluded, so they keep a chance to show recovery.
    fn resolve_by_statistics(
        &self,
        request: &Message,
        wire: &[u8],
        wire_id: u16,
        deadline: Instant,
    ) -> Result<Message, ForwardError> {
        let n = self.upstreams.len();
        // The shared counter is written only while some upstream still lacks samples.
        let probe_start = if self
            .stats
            .iter()
            .any(|stat| stat.samples.load(Ordering::Relaxed) == 0)
        {
            self.rr.fetch_add(1, Ordering::Relaxed)
        } else {
            0
        };
        let mut on_stack = [(0.0, 0); RANKED_ON_STACK];
        let mut on_heap = Vec::new();
        let order = if n <= RANKED_ON_STACK {
            &mut on_stack[..n]
        } else {
            on_heap.resize(n, (0.0, 0));
            &mut on_heap[..]
        };
        for (index, (rank, slot)) in order.iter_mut().enumerate() {
            *rank = self.stats[index].rank(index, n, probe_start);
            *slot = index;
        }
        order.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));

        let mut last = ForwardError::Timeout;
        let mut best: Option<(RespClass, Message)> = None;
        let trust = self.trust();
        let total = order.len();
        for (position, &(_, idx)) in order.iter().enumerate() {
            let Some(remaining) = attempt_timeout(deadline, total - position) else {
                break;
            };
            let started = Instant::now();
            match exchange_one(
                &self.upstreams[idx],
                wire,
                wire_id,
                request,
                remaining,
                &trust,
            ) {
                Ok(mut resp) => {
                    resp.header.id = request.header.id;
                    let class = response_class(request, &resp);

                    self.record_upstream_result(idx, started.elapsed(), class == RespClass::Final);
                    match class {
                        RespClass::Final => {
                            note_response_source(&self.labels[idx]);
                            return Ok(resp);
                        }
                        cls => {
                            observe_non_final(&self.upstreams[idx], cls, request, &resp);
                            keep_best(&mut best, cls, resp);
                        }
                    }
                }
                Err(error) => {
                    self.record_upstream_result(idx, started.elapsed(), false);
                    last = error;
                }
            }
        }
        best.map(|(_, message)| message).ok_or(last)
    }

    /// Only final answers count as success. Counting referrals or empty answers would keep an
    /// upstream that cannot answer at the top.
    fn record_upstream_result(&self, index: usize, elapsed: Duration, success: bool) {
        let stat = &self.stats[index];
        let ms = elapsed.as_secs_f64() * 1_000.0;
        let first = stat.samples.fetch_add(1, Ordering::Relaxed) == 0;
        let _ = stat
            .ewma_ms
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |bits| {
                let average = if first {
                    ms
                } else {
                    f64::from_bits(bits) * 0.8 + ms * 0.2
                };
                Some(average.to_bits())
            });
        let _ = stat
            .failures
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |failures| {
                Some(if success {
                    failures.saturating_sub(1)
                } else {
                    failures.saturating_add(1)
                })
            });
        if success {
            stat.ok.fetch_add(1, Ordering::Relaxed);
        } else {
            stat.fail.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Splits the total deadline across the attempts left.
    fn resolve_sequential(
        &self,
        start: usize,
        request: &Message,
        wire: &[u8],
        wire_id: u16,
        deadline: Instant,
    ) -> Result<Message, ForwardError> {
        let n = self.upstreams.len();
        let mut last = ForwardError::Timeout;
        let mut best: Option<(RespClass, Message)> = None;
        let trust = self.trust();
        for k in 0..n {
            let Some(remaining) = attempt_timeout(deadline, n - k) else {
                break;
            };
            let idx = (start + k) % n;
            let up = &self.upstreams[idx];
            let started = Instant::now();
            match exchange_one(up, wire, wire_id, request, remaining, &trust) {
                Ok(mut resp) => {
                    resp.header.id = request.header.id;
                    let cls = response_class(request, &resp);
                    self.record_upstream_result(idx, started.elapsed(), cls == RespClass::Final);
                    match cls {
                        RespClass::Final => {
                            note_response_source(&self.labels[idx]);
                            return Ok(resp);
                        }

                        cls => {
                            observe_non_final(up, cls, request, &resp);
                            keep_best(&mut best, cls, resp);
                        }
                    }
                }
                Err(e) => {
                    self.record_upstream_result(idx, started.elapsed(), false);
                    last = e;
                }
            }
        }
        best.map(|(_, m)| m).ok_or(last)
    }

    /// Picks by response class, not arrival: a final answer beats a referral or empty answer even
    /// when it arrives later. A fast "don't know" must not become the answer.
    fn resolve_parallel(
        &self,
        request: &Message,
        wire: &[u8],
        wire_id: u16,
        deadline: Instant,
    ) -> Result<Message, ForwardError> {
        use std::sync::mpsc;

        let n = self.upstreams.len();
        let batch_size = if self.parallel_limit == 0 {
            n
        } else {
            self.parallel_limit.min(n).max(1)
        };
        let start = self.rr.fetch_add(batch_size, Ordering::Relaxed) % n;
        let mut attempted = 0usize;
        let mut last = ForwardError::Timeout;
        let mut best: Option<(RespClass, Message)> = None;
        let trust = self.trust();
        let shared_wire: Arc<[u8]> = Arc::from(wire);
        let shared_request = Arc::new(request.clone());

        while attempted < n {
            let batches_left = (n - attempted).div_ceil(batch_size);
            let Some(batch_timeout) = attempt_timeout(deadline, batches_left) else {
                break;
            };
            let batch_deadline = deadline_after(batch_timeout);
            let wanted = batch_size.min(n - attempted);
            let granted = acquire_parallel_slots(wanted);

            if granted == 0 {
                let idx = (start + attempted) % n;
                let upstream = &self.upstreams[idx];
                let Some(remaining) = attempt_timeout(deadline, n - attempted) else {
                    break;
                };
                attempted += 1;
                let started = Instant::now();
                match exchange_one(upstream, wire, wire_id, request, remaining, &trust) {
                    Ok(mut response) => {
                        response.header.id = request.header.id;
                        let class = response_class(request, &response);
                        self.record_upstream_result(
                            idx,
                            started.elapsed(),
                            class == RespClass::Final,
                        );
                        match class {
                            RespClass::Final => {
                                note_response_source(&self.labels[idx]);
                                return Ok(response);
                            }
                            class => {
                                observe_non_final(upstream, class, request, &response);
                                keep_best(&mut best, class, response);
                            }
                        }
                    }
                    Err(error) => {
                        self.record_upstream_result(idx, started.elapsed(), false);
                        last = error;
                    }
                }
                continue;
            }

            type JobResult = (usize, Duration, Result<Message, ForwardError>);
            let (tx, rx) = mpsc::channel::<JobResult>();
            let mut submitted = 0usize;
            let mut synchronous = Vec::new();
            for offset in 0..granted {
                let index = (start + attempted + offset) % n;
                let job_upstream = self.upstreams[index].clone();
                let job_wire = shared_wire.clone();
                let job_request = shared_request.clone();
                let job_trust = trust.clone();
                let tx = tx.clone();
                if submit_parallel_job(move || {
                    let _guard = ParallelSlot;
                    let remaining = batch_deadline.saturating_duration_since(Instant::now());
                    let started = Instant::now();
                    let result = if remaining.is_zero() {
                        Err(ForwardError::Timeout)
                    } else {
                        exchange_one(
                            &job_upstream,
                            &job_wire,
                            wire_id,
                            &job_request,
                            remaining,
                            &job_trust,
                        )
                    };
                    let _ = tx.send((index, started.elapsed(), result));
                }) {
                    submitted += 1;
                } else {
                    release_parallel_slot();
                    let remaining = batch_deadline.saturating_duration_since(Instant::now());
                    let started = Instant::now();
                    let result = if remaining.is_zero() {
                        Err(ForwardError::Timeout)
                    } else {
                        let upstream = &self.upstreams[index];
                        exchange_one(upstream, wire, wire_id, request, remaining, &trust)
                    };
                    synchronous.push((index, started.elapsed(), result));
                }
            }
            drop(tx);
            attempted += granted;

            let mut handle_result = |index: usize,
                                     elapsed: Duration,
                                     result: Result<Message, ForwardError>|
             -> Option<Message> {
                match result {
                    Ok(mut response) => {
                        response.header.id = request.header.id;
                        let class = response_class(request, &response);
                        self.record_upstream_result(index, elapsed, class == RespClass::Final);
                        match class {
                            RespClass::Final => {
                                note_response_source(&self.labels[index]);
                                return Some(response);
                            }
                            class => {
                                let upstream = &self.upstreams[index];
                                observe_non_final(upstream, class, request, &response);
                                keep_best(&mut best, class, response);
                            }
                        }
                    }
                    Err(error) => {
                        self.record_upstream_result(index, elapsed, false);
                        last = error;
                    }
                }
                None
            };
            for (index, elapsed, result) in synchronous {
                if let Some(response) = handle_result(index, elapsed, result) {
                    return Ok(response);
                }
            }
            for _ in 0..submitted {
                let remaining = batch_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match rx.recv_timeout(remaining) {
                    Ok((index, elapsed, result)) => {
                        if let Some(response) = handle_result(index, elapsed, result) {
                            return Ok(response);
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        }

        best.map(|(_, message)| message).ok_or(last)
    }
}

/// Splits the time left across the attempts left. None when no time is left or the share is 0,
/// ending the attempts.
fn attempt_timeout(deadline: Instant, attempts_left: usize) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() || attempts_left == 0 {
        return None;
    }
    let divisor = u32::try_from(attempts_left).unwrap_or(u32::MAX);
    let timeout = remaining / divisor;
    (!timeout.is_zero()).then_some(timeout)
}

/// A huge configured timeout that would overflow the clock becomes an immediate expiry.
pub(crate) fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

/// A reused connection may already be dead; cutting its first try short moves to a fresh connection
/// without spending the whole budget on it.
const FIRST_TRY_CAP_DEFAULT: Duration = Duration::from_millis(1500);

const TCP_IDLE_REUSE_MAX_DEFAULT: Duration = Duration::from_secs(120);

#[cfg(test)]
thread_local! {
    static REUSE_OVERRIDE: std::cell::Cell<Option<(Duration, Duration)>> =
        const { std::cell::Cell::new(None) };
}

/// Lets tests check expiry without waiting in real time.
#[cfg(test)]
pub(crate) fn set_reuse_caps_for_test(first_try: Duration, tcp_idle: Duration) {
    REUSE_OVERRIDE.with(|c| c.set(Some((first_try, tcp_idle))));
}

#[cfg(test)]
pub(crate) fn clear_reuse_caps_for_test() {
    REUSE_OVERRIDE.with(|c| c.set(None));
}

pub(crate) fn first_try_cap() -> Duration {
    #[cfg(test)]
    if let Some((f, _)) = REUSE_OVERRIDE.with(|c| c.get()) {
        return f;
    }
    FIRST_TRY_CAP_DEFAULT
}

pub(crate) fn tcp_idle_reuse_max() -> Duration {
    #[cfg(test)]
    if let Some((_, t)) = REUSE_OVERRIDE.with(|c| c.get()) {
        return t;
    }
    TCP_IDLE_REUSE_MAX_DEFAULT
}

/// The smaller of the fixed cap and two fifths of the budget left, so a short total budget is not
/// swallowed by the fixed value.
pub(crate) fn bounded_first_try(deadline: Instant) -> Instant {
    let now = Instant::now();
    let slice = deadline.saturating_duration_since(now);
    let cap = first_try_cap().min(slice * 2 / 5);
    now.checked_add(cap).unwrap_or(deadline).min(deadline)
}

/// Decides whether a response becomes the answer or other upstreams are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RespClass {
    /// Actually answers the question; the only class counted as success.
    Final,

    Retryable,

    /// Formally successful but with no answer: NXDOMAIN without a proving SOA, NOERROR without
    /// records for the name asked. Taking it would cache a false "does not exist".
    Incomplete,
}

/// NXDOMAIN is final only with a proving SOA; a negative answer without one cannot be cached, so it
/// is Incomplete.
fn response_class(request: &Message, resp: &Message) -> RespClass {
    let rcode = resp.header.rcode;
    if rcode == ResponseCode::NXDomain.0 {
        return if !has_requested_answer(request, resp) && has_negative_soa(request, resp) {
            RespClass::Final
        } else {
            RespClass::Incomplete
        };
    }
    if rcode == ResponseCode::YXDomain.0 {
        return RespClass::Final;
    }
    if rcode != ResponseCode::NoError.0 {
        return RespClass::Retryable;
    }
    if has_requested_answer(request, resp) || has_negative_soa(request, resp) {
        RespClass::Final
    } else {
        RespClass::Incomplete
    }
}

static NON_FINAL_COUNTS: OnceLock<Mutex<HashMap<(Endpoint, RespClass), u64>>> = OnceLock::new();
/// Bounds memory however many servers send such responses.
const MAX_NON_FINAL_COUNTERS: usize = 1024;

fn increment_non_final_count(
    counts: &mut HashMap<(Endpoint, RespClass), u64>,
    key: (Endpoint, RespClass),
) -> u64 {
    if !counts.contains_key(&key) && counts.len() >= MAX_NON_FINAL_COUNTERS {
        if let Some(victim) = counts.keys().next().cloned() {
            counts.remove(&victim);
        }
    }
    let count = counts.entry(key).or_insert(0);
    *count = count.saturating_add(1);
    *count
}

/// Counters are bounded and logging is rate-limited, so an upstream that keeps sending incomplete
/// answers does not turn the log into load.
fn observe_non_final(upstream: &Upstream, class: RespClass, request: &Message, response: &Message) {
    let count = {
        let mut counts = NON_FINAL_COUNTS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        increment_non_final_count(&mut counts, (upstream.endpoint.clone(), class))
    };
    if count == 1 || count.is_power_of_two() {
        let (qname, qtype) = request
            .questions
            .first()
            .map(|question| {
                (
                    question.name.to_ascii_lower(),
                    format!("{:?}", question.qtype),
                )
            })
            .unwrap_or_else(|| ("-".to_string(), "-".to_string()));
        onetdns_core::warn!(event = "forward.upstream_response_anomaly",
            upstream = %upstream.endpoint,
            transport = ?upstream.transport,
            response_class = ?class,
            rcode = response.header.rcode,
            answers = response.answers.len(),
            authorities = response.authorities.len(),
            qname = %qname,
            qtype = %qtype,
            count = count,
            "Upstream DNS server returned a message that is not a final response"
        );
    }
}

fn keep_best(best: &mut Option<(RespClass, Message)>, cls: RespClass, resp: Message) {
    let replace = match best {
        None => true,
        Some((RespClass::Incomplete, _)) => cls == RespClass::Retryable,
        _ => false,
    };
    if replace {
        *best = Some((cls, resp));
    }
}

/// Whether the proving SOA comes from an ancestor zone of the query name. Without this check, a
/// response with any SOA attached would prove a name absent, letting an attacker plant negative
/// answers for arbitrary names in the cache.
fn has_negative_soa(request: &Message, resp: &Message) -> bool {
    let Some(question) = request.questions.first() else {
        return false;
    };
    let Some(terminal) = terminal_answer_name(question, &resp.answers) else {
        return false;
    };
    resp.authorities.iter().any(|record| {
        record.class == question.qclass
            && record.rtype == RecordType::SOA
            && record.name.num_labels() <= terminal.num_labels()
            && terminal
                .suffix(record.name.num_labels())
                .eq_ignore_case(&record.name)
    })
}

/// Follows the CNAME/DNAME chain and checks the final name has records; without following it,
/// normal alias answers would be judged incomplete.
fn has_requested_answer(req: &Message, resp: &Message) -> bool {
    let Some(question) = req.questions.first() else {
        return false;
    };
    if question.qtype == RecordType::ANY {
        return cname_target_at(&question.name, question.qclass, &resp.answers).is_ok()
            && resp.answers.iter().any(|record| {
                record.class == question.qclass && record.name.eq_ignore_case(&question.name)
            });
    }

    let mut current = question.name.clone();
    let mut seen = HashSet::<Vec<u8>>::new();
    for _ in 0..16 {
        let cname = match cname_target_at(&current, question.qclass, &resp.answers) {
            Ok(target) => target,
            Err(()) => return false,
        };
        if resp.answers.iter().any(|record| {
            record.class == question.qclass
                && record.name.eq_ignore_case(&current)
                && record.rtype == question.qtype
        }) {
            return true;
        }
        if !seen.insert(current.canonical_key()) {
            return false;
        }
        let target = cname.or_else(|| dname_target(&current, question.qclass, &resp.answers));
        let Some(target) = target else {
            return false;
        };
        current = target;
    }
    false
}

fn cname_target_at(
    owner: &Name,
    qclass: onetdns_proto::DnsClass,
    answers: &[onetdns_proto::Record],
) -> Result<Option<Name>, ()> {
    let mut target: Option<Name> = None;
    for record in answers {
        if record.class != qclass || !record.name.eq_ignore_case(owner) {
            continue;
        }
        if let RData::Cname(candidate) = &record.rdata {
            if target
                .as_ref()
                .is_some_and(|current| !current.eq_ignore_case(candidate))
            {
                return Err(());
            }
            target = Some(candidate.clone());
        }
    }
    if target.is_some()
        && answers.iter().any(|record| {
            record.class == qclass
                && record.name.eq_ignore_case(owner)
                && !matches!(
                    record.rtype,
                    RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
                )
        })
    {
        return Err(());
    }
    Ok(target)
}

fn dname_target(
    current: &Name,
    qclass: onetdns_proto::DnsClass,
    answers: &[onetdns_proto::Record],
) -> Option<Name> {
    let record = answers
        .iter()
        .filter(|record| {
            record.class == qclass
                && matches!(&record.rdata, RData::Dname(_))
                && current.num_labels() > record.name.num_labels()
                && current
                    .suffix(record.name.num_labels())
                    .eq_ignore_case(&record.name)
        })
        .max_by_key(|record| record.name.num_labels())?;
    let RData::Dname(target_suffix) = &record.rdata else {
        return None;
    };
    if answers.iter().any(|candidate| {
        candidate.class == qclass
            && candidate.name.eq_ignore_case(&record.name)
            && matches!(
                &candidate.rdata,
                RData::Dname(other) if !other.eq_ignore_case(target_suffix)
            )
    }) {
        return None;
    }
    let prefix_len = current.num_labels() - record.name.num_labels();
    let mut labels: Vec<Vec<u8>> = current
        .labels()
        .take(prefix_len)
        .map(<[u8]>::to_vec)
        .collect();
    labels.extend(target_suffix.labels().map(<[u8]>::to_vec));
    Name::from_labels(labels).ok()
}

/// The chain length is capped; two CNAMEs pointing at each other would loop forever.
fn terminal_answer_name(
    question: &onetdns_proto::Question,
    answers: &[onetdns_proto::Record],
) -> Option<Name> {
    let mut current = question.name.clone();
    let mut seen = HashSet::new();
    for _ in 0..16 {
        if !seen.insert(current.canonical_key()) {
            return None;
        }
        let next = match cname_target_at(&current, question.qclass, answers) {
            Ok(Some(target)) => Some(target),
            Ok(None) => dname_target(&current, question.qclass, answers),
            Err(()) => return None,
        };
        match next {
            Some(next) => current = next,
            None => return Some(current),
        }
    }
    None
}

fn exchange_one(
    up: &Upstream,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
    trust: &TrustStore,
) -> Result<Message, ForwardError> {
    match (&up.transport, &up.endpoint) {
        (Transport::Dot { server_name }, endpoint) => dot::exchange(
            endpoint,
            server_name,
            wire,
            wire_id,
            request,
            timeout,
            trust,
        ),
        (Transport::Doh { server_name, path }, endpoint) => {
            doh::exchange(endpoint, server_name, path, wire, request, timeout, trust)
        }
        (Transport::Udp, Endpoint::Direct(addr)) => {
            udp_exchange(*addr, wire, wire_id, request, timeout, false)
        }
        (Transport::Tcp, Endpoint::Direct(addr)) => {
            tcp_exchange(*addr, wire, wire_id, request, timeout)
        }
        (Transport::Doq { server_name }, Endpoint::Direct(addr)) => {
            doq::exchange(*addr, server_name, wire, request, timeout, trust)
        }
        (Transport::Doh3 { server_name, path }, Endpoint::Direct(addr)) => {
            doh3::exchange(*addr, server_name, path, wire, request, timeout, trust)
        }
        (
            Transport::Dnscrypt {
                provider_name,
                public_key,
                relay,
            },
            Endpoint::Direct(addr),
        ) => dnscrypt::exchange(
            dnscrypt::Server {
                addr: *addr,
                provider_name,
                public_key,
                relay: *relay,
            },
            wire,
            wire_id,
            request,
            timeout,
        ),
        (
            Transport::Odoh {
                server_name,
                path,
                target_name,
                target_addr,
            },
            Endpoint::Direct(addr),
        ) => odoh::exchange(
            *addr,
            server_name,
            path,
            (target_name, *target_addr),
            wire,
            request,
            timeout,
            trust,
        ),
        (
            Transport::Ohttp {
                server_name,
                path,
                target_host,
                target_path,
                target_name,
                target_addr,
            },
            Endpoint::Direct(addr),
        ) => ohttp::exchange(
            *addr,
            server_name,
            path,
            (target_host, target_path),
            (target_name, *target_addr),
            wire,
            request,
            timeout,
            trust,
        ),
        // Sending these directly would go around the proxy the operator chose.
        (_, Endpoint::Socks5 { .. }) => Err(ForwardError::Io(
            "Only DoT and DoH upstreams can go through a SOCKS5 proxy".into(),
        )),
    }
}

#[derive(Clone, Copy, PartialEq)]
/// Mixed case in queries makes spoofed answers harder to match, but the answer must echo the mix
/// exactly, so it works only with upstreams that do.
enum CasePolicy {
    Normalized,

    Exact,

    /// Compares ignoring case but returns the caller's form.
    MergedExact,
}

/// Queries a given server directly, as the recursive resolver does with authoritative servers.
/// Question case is merged in the response.
pub fn query_server(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    query_server_with_case_policy(
        server,
        request,
        timeout,
        CasePolicy::Normalized,
        AuthorityTransport::Udp,
    )
}

/// The answer's question case must match what was sent exactly: this is where 0x20 encoding is
/// checked, and a case pattern different from the random one sent is treated as spoofed and
/// dropped.
pub fn query_server_case_sensitive(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    query_server_with_case_policy(
        server,
        request,
        timeout,
        CasePolicy::Exact,
        AuthorityTransport::Udp,
    )
}

/// For when 0x20 encoding is off.
pub fn query_server_case_merged(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    query_server_with_case_policy(
        server,
        request,
        timeout,
        CasePolicy::MergedExact,
        AuthorityTransport::Udp,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthorityTransport {
    /// Falls back to TCP on a truncated answer.
    Udp,

    /// TCP from the start, for networks where a middlebox intercepts UDP 53 and answers itself;
    /// there, UDP answers do not come from the authoritative server.
    Tcp,

    /// Opportunistic encryption to the server's encrypted endpoint; see `OpportunisticEncryption`.
    Encrypted(Encryption),
}

/// `merge_case` compares ignoring case and returns the caller's form; otherwise names are
/// lowercased.
pub fn query_server_over(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
    transport: AuthorityTransport,
    merge_case: bool,
) -> Result<Message, ForwardError> {
    let policy = if merge_case {
        CasePolicy::MergedExact
    } else {
        CasePolicy::Normalized
    };
    query_server_with_case_policy(server, request, timeout, policy, transport)
}

fn query_server_with_case_policy(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
    policy: CasePolicy,
    transport: AuthorityTransport,
) -> Result<Message, ForwardError> {
    let normalize_key_case = policy != CasePolicy::Exact;
    let exact_wire_echo = policy != CasePolicy::Normalized;

    let wire = request
        .try_encode()
        .map_err(|_| ForwardError::BadResponse)?;
    let key = AuthorityQueryKey::for_flight(server, transport, &wire, request, normalize_key_case);
    let Some(key) = key else {
        return query_server_uncollapsed(
            server,
            request,
            timeout,
            exact_wire_echo,
            wire,
            transport,
        );
    };

    let acquired = { acquire_authority_flight(&mut authority_flights().lock_for(&key), &key) };
    let Some((flight, leader)) = acquired else {
        return query_server_uncollapsed(
            server,
            request,
            timeout,
            exact_wire_echo,
            wire,
            transport,
        );
    };

    let result = if leader {
        let result =
            query_server_uncollapsed(server, request, timeout, exact_wire_echo, wire, transport);
        settle_authority_flight(&key, &flight, &result);
        result
    } else {
        flight.wait(timeout)
    };

    let result = conform_authority_answer(request, policy, result);
    if result.is_ok() {
        note_response_addr(server);
    }
    result
}

/// Makes a shared answer this caller's: the 0x20 check under `Exact`, and its ID, opcode, and
/// question.
fn conform_authority_answer(
    request: &Message,
    policy: CasePolicy,
    mut result: Result<Message, ForwardError>,
) -> Result<Message, ForwardError> {
    if policy == CasePolicy::Exact
        && result
            .as_ref()
            .is_ok_and(|response| !questions_case_exact(&request.questions, &response.questions))
    {
        result = Err(ForwardError::BadResponse);
    }
    if let Ok(response) = &mut result {
        response.header.id = request.header.id;
        response.header.opcode = request.header.opcode;
        if policy != CasePolicy::Exact {
            response.questions = request.questions.clone();
        }
    }
    result
}

/// Octet-for-octet comparison of question sections, the core of the 0x20 check.
fn questions_case_exact(
    sent: &[onetdns_proto::Question],
    received: &[onetdns_proto::Question],
) -> bool {
    sent.len() == received.len()
        && sent.iter().zip(received).all(|(left, right)| {
            left.qtype == right.qtype
                && left.qclass == right.qclass
                && left.name.labels().len() == right.name.labels().len()
                && left
                    .name
                    .labels()
                    .iter()
                    .zip(right.name.labels())
                    .all(|(left, right)| left == right)
        })
}

/// Exchanges directly, outside single-flight.
fn query_server_uncollapsed(
    server: SocketAddr,
    request: &Message,
    timeout: Duration,
    require_exact_question_case: bool,
    mut wire: Vec<u8>,
    transport: AuthorityTransport,
) -> Result<Message, ForwardError> {
    let wire_id = next_id();
    wire[0..2].copy_from_slice(&wire_id.to_be_bytes());
    let mut response = match transport {
        AuthorityTransport::Udp => udp_exchange(
            server,
            &wire,
            wire_id,
            request,
            timeout,
            require_exact_question_case,
        )?,
        AuthorityTransport::Tcp => tcp_exchange(server, &wire, wire_id, request, timeout)?,
        AuthorityTransport::Encrypted(encryption) => {
            opportunistic::exchange(server, encryption, &wire, wire_id, request, timeout)?
        }
    };
    response.header.id = request.header.id;
    Ok(response)
}

/// Connecting to an encrypted upstream needs its address, and that lookup cannot go through the
/// upstream itself, so a separate bootstrap server is used. Only addresses on the queried name's
/// CNAME chain are accepted; using addresses of other names in the response would let the bootstrap
/// server steer this server anywhere.
pub fn resolve_via_bootstrap(
    host: &str,
    bootstrap: &[std::net::IpAddr],
    timeout: Duration,
) -> Option<(std::net::IpAddr, u32)> {
    use onetdns_proto::{Name, RecordType};
    if bootstrap.is_empty() {
        return None;
    }
    let deadline = deadline_after(timeout);
    let mut current = Name::from_str(host).ok()?;
    let mut seen = HashSet::new();
    let mut chain_ttl: Option<u32> = None;
    for _ in 0..8 {
        if !seen.insert(current.canonical_key()) {
            return None;
        }
        let mut cname: Option<(Name, u32)> = None;
        for qtype in [RecordType::A, RecordType::AAAA] {
            let q = Message::query(0, current.clone(), qtype);
            for &bip in bootstrap {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return None;
                }
                let Ok(resp) = query_server(SocketAddr::new(bip, 53), &q, remaining) else {
                    continue;
                };
                let (address, next) = bootstrap_answer(&resp, &current, qtype);
                if let Some((address, ttl)) = address {
                    return Some((address, chain_ttl.map_or(ttl, |previous| previous.min(ttl))));
                }
                if let Some((next, ttl)) = next {
                    match &mut cname {
                        Some((existing, existing_ttl)) if existing.eq_ignore_case(&next) => {
                            *existing_ttl = (*existing_ttl).min(ttl);
                        }
                        Some(_) => return None,
                        None => cname = Some((next, ttl)),
                    }
                }
            }
        }
        let (next, ttl) = cname?;
        chain_ttl = Some(chain_ttl.map_or(ttl, |previous| previous.min(ttl)));
        current = next;
    }
    None
}

/// Collects addresses only for names on the alias chain; a response whose chains disagree is
/// discarded whole.
fn bootstrap_answer(
    response: &Message,
    start: &onetdns_proto::Name,
    qtype: onetdns_proto::RecordType,
) -> (
    Option<(std::net::IpAddr, u32)>,
    Option<(onetdns_proto::Name, u32)>,
) {
    use onetdns_proto::{RData, RecordType, ResponseCode};
    if response.header.rcode != ResponseCode::NoError.0 {
        return (None, None);
    }
    let mut current = start.clone();
    let mut seen = HashSet::new();
    let mut cname = None;
    let mut chain_ttl: Option<u32> = None;
    for _ in 0..8 {
        if !seen.insert(current.canonical_key()) {
            return (None, None);
        }
        let next = match cname_target_at(&current, onetdns_proto::DnsClass::IN, &response.answers) {
            Ok(next) => next,
            Err(()) => return (None, None),
        };
        if let Some((address, ttl)) = response.answers.iter().find_map(|answer| {
            if !answer.name.eq_ignore_case(&current) || answer.rtype != qtype {
                return None;
            }
            let address = match (&answer.rdata, qtype) {
                (RData::A(ip), RecordType::A) => std::net::IpAddr::V4(*ip),
                (RData::Aaaa(ip), RecordType::AAAA) => std::net::IpAddr::V6(*ip),
                _ => return None,
            };
            Some((address, answer.ttl))
        }) {
            return (
                Some((address, chain_ttl.map_or(ttl, |previous| previous.min(ttl)))),
                cname,
            );
        }
        let Some(next) = next else {
            break;
        };
        let Some(ttl) = response
            .answers
            .iter()
            .filter(|record| {
                record.class == onetdns_proto::DnsClass::IN
                    && record.name.eq_ignore_case(&current)
                    && matches!(&record.rdata, RData::Cname(candidate) if candidate.eq_ignore_case(&next))
            })
            .map(|record| record.ttl)
            .min()
        else {
            return (None, None);
        };
        let effective_ttl = chain_ttl.map_or(ttl, |previous| previous.min(ttl));
        chain_ttl = Some(effective_ttl);
        cname = Some((next.clone(), effective_ttl));
        current = next;
    }
    (None, cname)
}

/// The EDNS UDP size advertised to upstream and authoritative servers. OPT is hop by hop (RFC
/// 6891), so a client's larger size is not passed on: answers that large would arrive fragmented,
/// and fragments are often lost. A larger answer comes back truncated and is fetched over TCP.
pub const UPSTREAM_UDP_PAYLOAD: u16 = 1232;

fn upstream_wire(request: &Message) -> Result<Vec<u8>, ForwardError> {
    let capped;
    let request = match request.opt() {
        Some(opt) if opt.class.0 > UPSTREAM_UDP_PAYLOAD => {
            let mut copy = request.clone();
            for record in &mut copy.additionals {
                if record.rtype == RecordType::OPT {
                    record.class.0 = UPSTREAM_UDP_PAYLOAD;
                }
            }
            capped = copy;
            &capped
        }
        _ => request,
    };
    request.try_encode().map_err(|_| ForwardError::BadResponse)
}

/// Takes a socket from the pool.
fn udp_exchange(
    upstream: SocketAddr,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
    require_exact_question_case: bool,
) -> Result<Message, ForwardError> {
    // Opening a socket counts against the timeout; it can take long enough to leave the next
    // upstream no time.
    let deadline = deadline_after(timeout);
    let bind = outgoing_bind(upstream);
    let mut socket = take_pooled_udp_socket(bind, false).map_err(io_err)?;
    let mut exchange = ExchangeSocket {
        sock: &socket.sock,
        rcv_timeout: socket.rcv_timeout,
    };
    let result = udp_exchange_on(
        &mut exchange,
        upstream,
        wire,
        wire_id,
        request,
        deadline,
        require_exact_question_case,
    );
    socket.rcv_timeout = exchange.rcv_timeout;

    if result.is_ok() {
        return_pooled_udp_socket(bind, socket);
    } else {
        discard_pooled_udp_socket(bind, socket);
    }
    result
}

struct ExchangeSocket<'a> {
    sock: &'a UdpSocket,
    rcv_timeout: Option<Duration>,
}

/// Keeps receiving until the deadline, dropping answers whose ID or question does not match, so
/// spoofing attempts cannot take the real answer's place. The loop never runs past the deadline, so
/// flooding invalid answers cannot extend the query budget. Retries over TCP on TC.
fn udp_exchange_on(
    exchange: &mut ExchangeSocket<'_>,
    upstream: SocketAddr,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    deadline: Instant,
    require_exact_question_case: bool,
) -> Result<Message, ForwardError> {
    let sock = exchange.sock;
    sock.send_to(wire, upstream).map_err(io_err)?;
    let mut saw_case_mismatch = false;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(if saw_case_mismatch {
                ForwardError::BadResponse
            } else {
                ForwardError::Timeout
            });
        }

        if !rcv_timeout_reusable(exchange.rcv_timeout, remaining) {
            sock.set_read_timeout(Some(remaining)).map_err(io_err)?;
            exchange.rcv_timeout = Some(remaining);
        }
        let received = UDP_RECV_BUFFER.with(|slot| {
            let mut buf = slot.borrow_mut();
            sock.recv_from(&mut buf).map(|(n, from)| {
                // Only datagrams from the upstream we queried are parsed; mismatched sources are
                // dropped below anyway, so filter before paying for the parse.
                if from == upstream {
                    (from, Message::parse_udp_reply(&buf[..n]))
                } else {
                    (from, None)
                }
            })
        });
        let (from, parsed) = match received {
            Ok(v) => v,
            // A reused timeout may be up to 1 ms short, and a socket timeout can end slightly early;
            // the loop's start ends the exchange once the deadline has passed.
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(io_err(e)),
        };

        if from != upstream {
            continue;
        }
        let Some(resp) = parsed else {
            continue;
        };
        if validate_response(request, &resp, Some(wire_id)).is_err() {
            continue;
        }
        if require_exact_question_case && !questions_case_exact(&request.questions, &resp.questions)
        {
            saw_case_mismatch = true;
            continue;
        }
        if resp.header.truncated {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ForwardError::Timeout);
            }
            return tcp_exchange(upstream, wire, wire_id, request, remaining);
        }
        return Ok(resp);
    }
}

struct Idle<C> {
    conn: C,
    last_used: Instant,
}

/// Connections between queries to authoritative servers. Shared by the process, so a resolver
/// thread can use a connection another one opened, and split by key, so threads asking different
/// servers rarely take the same lock. Both checking a connection on a take and closing one can be
/// system calls, so neither holds the lock.
struct SharedIdle<K, C> {
    shards: Sharded<IdlePool<K, C>>,
    /// False once the server has closed the connection.
    open: fn(&C) -> bool,
}

impl<K: std::hash::Hash + Eq + Clone, C> SharedIdle<K, C> {
    fn new(open: fn(&C) -> bool) -> Self {
        Self {
            shards: Sharded::new(IDLE_TOTAL, |cap| {
                IdlePool::new(cap, cap * NO_REUSE_MAX / IDLE_TOTAL)
            }),
            open,
        }
    }

    /// Skips connections idle too long or closed by the server. One closed after this check makes
    /// its first exchange fail at once, and the caller retries on a new connection.
    fn take(&self, key: &K) -> Option<C> {
        let key = self.shards.hashed(key.clone());
        loop {
            let idle = self.shards.lock_for(&key).pop(&key)?;
            if usable(&idle, self.open) {
                return Some(idle.conn);
            }
        }
    }

    fn put(&self, key: K, conn: C) {
        let key = self.shards.hashed(key);
        let closing = self.shards.lock_for(&key).put(key, conn);
        drop(closing);
    }

    /// Called when a kept connection stayed open but left the query unanswered.
    fn stop_reusing(&self, key: &K) {
        let key = self.shards.hashed(key.clone());
        let closing = self.shards.lock_for(&key).stop_reusing(&key);
        drop(closing);
    }

    /// Checks under each shard's lock in turn, at most its share of `IDLE_TOTAL`.
    fn sweep(&self) {
        for mut shard in self.shards.each() {
            let closing = shard.sweep(self.open);
            drop(shard);
            drop(closing);
        }
    }
}

fn usable<C>(idle: &Idle<C>, open: fn(&C) -> bool) -> bool {
    idle.last_used.elapsed() < tcp_idle_reuse_max() && open(&idle.conn)
}

/// One shard of a [`SharedIdle`], found by the key hash that picked the shard. Hands back the
/// connections it lets go, for the caller to close after unlocking.
struct IdlePool<K, C> {
    idle: HashedMap<K, Vec<Idle<C>>>,
    total: usize,
    cap: usize,
    /// Servers whose connections are not kept, and until when.
    no_reuse: HashedMap<K, Instant>,
    no_reuse_max: usize,
}

/// As many as concurrent queries to one server need.
const IDLE_PER_SERVER: usize = 2;

/// Some servers acknowledge a second query on a connection and never answer it. Each query
/// would then wait out the first-try deadline before asking on a new connection.
const NO_REUSE_FOR: Duration = Duration::from_secs(24 * 60 * 60);

const NO_REUSE_MAX: usize = 4096;

/// Recursion goes through hundreds of servers; without a cap idle connections would use up file
/// descriptors.
const IDLE_TOTAL: usize = 256;

/// How often kept connections that servers closed or that sat past the reuse limit are closed.
/// Without it they would hold descriptors until their server is asked again.
const IDLE_SWEEP_EVERY: Duration = Duration::from_secs(10);

impl<K: Eq + Clone, C> IdlePool<K, C> {
    fn new(cap: usize, no_reuse_max: usize) -> Self {
        Self {
            idle: HashedMap::default(),
            total: 0,
            cap,
            no_reuse: HashedMap::default(),
            no_reuse_max,
        }
    }

    /// Returns the server's kept connections.
    fn stop_reusing(&mut self, key: &Hashed<K>) -> Vec<Idle<C>> {
        let dropped = self.idle.remove(key).unwrap_or_default();
        self.total -= dropped.len();
        let now = Instant::now();
        if self.no_reuse.len() >= self.no_reuse_max {
            self.no_reuse.retain(|_, until| now < *until);
        }
        if self.no_reuse.len() >= self.no_reuse_max {
            let earliest = self
                .no_reuse
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(key, _)| key.clone());
            if let Some(earliest) = earliest {
                self.no_reuse.remove(&earliest);
            }
        }
        self.no_reuse
            .insert(key.clone(), now.checked_add(NO_REUSE_FOR).unwrap_or(now));
        dropped
    }

    /// Returns the connections no longer usable.
    fn sweep(&mut self, open: fn(&C) -> bool) -> Vec<Idle<C>> {
        let now = Instant::now();
        self.no_reuse.retain(|_, until| now < *until);
        let mut closing = Vec::new();
        self.idle.retain(|_, conns| {
            let mut index = 0;
            while index < conns.len() {
                if usable(&conns[index], open) {
                    index += 1;
                } else {
                    closing.push(conns.remove(index));
                }
            }
            !conns.is_empty()
        });
        self.total -= closing.len();
        closing
    }

    /// The connection kept last, unchecked.
    fn pop(&mut self, key: &Hashed<K>) -> Option<Idle<C>> {
        let conns = self.idle.get_mut(key)?;
        let idle = conns.pop()?;
        if conns.is_empty() {
            self.idle.remove(key);
        }
        self.total -= 1;
        Some(idle)
    }

    /// Past the per-server cap, or for a server whose connections are not kept, returns the
    /// connection. At the shard's cap the connection unused longest makes room and is returned
    /// instead, so connections to servers no longer asked cannot fill the pool.
    fn put(&mut self, key: Hashed<K>, conn: C) -> Option<C> {
        if self
            .idle
            .get(&key)
            .is_some_and(|conns| conns.len() >= IDLE_PER_SERVER)
            || self
                .no_reuse
                .get(&key)
                .is_some_and(|until| Instant::now() < *until)
        {
            return Some(conn);
        }
        let mut evicted = None;
        if self.total >= self.cap {
            let oldest = self
                .idle
                .iter()
                .min_by_key(|(_, conns)| conns[0].last_used)
                .map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                let conns = self.idle.get_mut(&oldest).expect("the key was just found");
                evicted = Some(conns.remove(0).conn);
                if conns.is_empty() {
                    self.idle.remove(&oldest);
                }
                self.total -= 1;
            }
        }
        self.idle.entry(key).or_default().push(Idle {
            conn,
            last_used: Instant::now(),
        });
        self.total += 1;
        evicted
    }
}

/// Creates a process-wide pool and the thread that sweeps it every `IDLE_SWEEP_EVERY`.
fn shared_idle_pool<K, C>(
    pool: &'static OnceLock<SharedIdle<K, C>>,
    open: fn(&C) -> bool,
) -> &'static SharedIdle<K, C>
where
    K: std::hash::Hash + Eq + Clone + Send + 'static,
    C: Send + 'static,
{
    let mut created = false;
    let shared = pool.get_or_init(|| {
        created = true;
        SharedIdle::new(open)
    });
    if created {
        let spawned = std::thread::Builder::new()
            .name("idle-conn-sweep".into())
            .spawn(move || loop {
                std::thread::sleep(IDLE_SWEEP_EVERY);
                shared.sweep();
            });
        if let Err(error) = spawned {
            onetdns_core::warn!(event = "forward.idle_sweep_thread_failed", %error,
                "Could not start the thread that closes idle connections; they are closed when reused instead");
        }
    }
    shared
}

/// Whether an idle connection is still usable: nothing to read and not ended. Bytes waiting on an
/// idle connection are a TLS close notice ahead of the end or a stray message, so they count as
/// closed.
pub(crate) fn peer_open(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let open = nonblocking_peer_open(stream);
    stream.set_nonblocking(false).is_ok() && open
}

/// `peer_open` for a stream that is already non-blocking.
fn nonblocking_peer_open(stream: &TcpStream) -> bool {
    matches!(
        stream.peek(&mut [0u8; 1]),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    )
}

pub(crate) fn question_matches(req: &Message, resp: &Message) -> bool {
    req.questions.len() == resp.questions.len()
        && req.questions.iter().zip(&resp.questions).all(|(a, b)| {
            a.qtype == b.qtype && a.qclass == b.qclass && a.name.eq_ignore_case(&b.name)
        })
}

/// Both ID and question must match; otherwise anyone's response would enter this server's cache.
pub(crate) fn validate_response(
    request: &Message,
    response: &Message,
    expected_id: Option<u16>,
) -> Result<(), ForwardError> {
    if !response.header.response
        || response.header.opcode != request.header.opcode
        || expected_id.is_some_and(|id| response.header.id != id)
        || !question_matches(request, response)
    {
        return Err(ForwardError::BadResponse);
    }
    Ok(())
}

pub(crate) fn io_err(e: std::io::Error) -> ForwardError {
    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
        ForwardError::Timeout
    } else {
        ForwardError::Io(e.to_string())
    }
}

/// Logs why an encrypted upstream connection failed. The reason is folded into TransportExhausted
/// on the way up, and only here is it known whether the certificate expired, the CA is unknown, or
/// the server is unreachable, which covers most encrypted upstream failures. Logs only power-of-two
/// occurrences per transport, since a dead upstream fails every query.
pub(crate) fn note_upstream_connect_failure(
    transport: &'static str,
    addr: impl std::fmt::Display,
    server_name: &str,
    error: &impl std::fmt::Display,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    /// Per transport: dot, doh, doq, doh3, dnscrypt.
    static COUNTS: [AtomicU64; 5] = [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ];
    let slot = match transport {
        "dot" => 0,
        "doh" => 1,
        "doq" => 2,
        "dnscrypt" => 4,
        _ => 3,
    };
    let count = COUNTS[slot].fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        onetdns_core::warn!(event = "forward.upstream_connect_failed", transport = transport, addr = %addr, server_name = server_name, count = count, %error, "Could not connect to the encrypted upstream DNS server");
    }
}

type ParallelJob = Box<dyn FnOnce() + Send + 'static>;

const MAX_PARALLEL_INFLIGHT: usize = 512;
/// How long an idle parallel worker stays.
const PARALLEL_WORKER_IDLE: Duration = Duration::from_secs(30);
static PARALLEL_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
static PARALLEL_EXECUTOR: OnceLock<ParallelExecutor> = OnceLock::new();

struct ParallelQueue {
    jobs: VecDeque<ParallelJob>,
}

/// Grows with demand and empties when idle.
struct ParallelExecutorShared {
    queue: Mutex<ParallelQueue>,
    ready: Condvar,
    live: AtomicUsize,
    /// Workers free to take a job, including ones still starting.
    idle: AtomicUsize,
    next_worker: AtomicUsize,
}

/// Bounded dynamic worker pool for the Parallel strategy.
struct ParallelExecutor {
    shared: Arc<ParallelExecutorShared>,
    /// Queue length limit.
    capacity: usize,
    max_workers: usize,
    idle_timeout: Duration,
}

impl ParallelExecutor {
    /// No threads until the first job.
    fn new(max_workers: usize, capacity: usize, idle_timeout: Duration) -> Self {
        Self {
            shared: Arc::new(ParallelExecutorShared {
                queue: Mutex::new(ParallelQueue {
                    jobs: VecDeque::new(),
                }),
                ready: Condvar::new(),
                live: AtomicUsize::new(0),
                idle: AtomicUsize::new(0),
                next_worker: AtomicUsize::new(0),
            }),
            capacity: capacity.max(1),
            max_workers: max_workers.max(1),
            idle_timeout,
        }
    }

    /// The caller must hold the queue lock.
    fn spawn_worker_locked(&self) -> bool {
        let index = self.shared.next_worker.fetch_add(1, Ordering::Relaxed);
        self.shared.live.fetch_add(1, Ordering::Relaxed);
        self.shared.idle.fetch_add(1, Ordering::Relaxed);
        let shared = self.shared.clone();
        let idle_timeout = self.idle_timeout;
        match std::thread::Builder::new()
            .name(format!("onetdns-forward-parallel-{index}"))
            .spawn(move || parallel_worker_loop(shared, idle_timeout))
        {
            Ok(_) => true,
            Err(error) => {
                self.shared.live.fetch_sub(1, Ordering::Relaxed);
                self.shared.idle.fetch_sub(1, Ordering::Relaxed);
                /// Logs only samples, so repeated resource exhaustion does not exhaust the log too.
                static FAILURES: AtomicUsize = AtomicUsize::new(0);
                let count = FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
                if count.is_power_of_two() {
                    onetdns_core::warn!(event = "forward.parallel_worker_start_failed", index, count, %error, "Could not start parallel upstream query workers; handling those queries sequentially");
                }
                false
            }
        }
    }

    /// Adds workers only as far as the current backlog needs.
    fn try_submit(&self, job: ParallelJob) -> bool {
        let mut queue = self
            .shared
            .queue
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if queue.jobs.len() >= self.capacity {
            return false;
        }
        if self.shared.live.load(Ordering::Relaxed) == 0 && !self.spawn_worker_locked() {
            return false;
        }
        queue.jobs.push_back(job);
        let queued = queue.jobs.len();
        let idle = self.shared.idle.load(Ordering::Relaxed);
        let room = self
            .max_workers
            .saturating_sub(self.shared.live.load(Ordering::Relaxed));
        for _ in 0..queued.saturating_sub(idle).min(room) {
            if !self.spawn_worker_locked() {
                break;
            }
        }
        drop(queue);
        self.shared.ready.notify_one();
        true
    }
}

/// A job's panic is contained to that job; the worker takes the next one.
fn parallel_worker_loop(shared: Arc<ParallelExecutorShared>, idle_timeout: Duration) {
    loop {
        let job = {
            let mut queue = shared
                .queue
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            loop {
                if let Some(job) = queue.jobs.pop_front() {
                    shared.idle.fetch_sub(1, Ordering::Relaxed);
                    break job;
                }
                let (next, wait) = shared
                    .ready
                    .wait_timeout(queue, idle_timeout)
                    .unwrap_or_else(|error| error.into_inner());
                queue = next;
                if wait.timed_out() && queue.jobs.is_empty() {
                    shared.idle.fetch_sub(1, Ordering::Relaxed);
                    shared.live.fetch_sub(1, Ordering::Relaxed);
                    return;
                }
            }
        };
        let _ = onetdns_core::isolation::catch_request(job);
        shared.idle.fetch_add(1, Ordering::Relaxed);
    }
}

fn parallel_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(4))
        .unwrap_or(32)
        .clamp(8, 128)
}

fn parallel_executor() -> &'static ParallelExecutor {
    PARALLEL_EXECUTOR.get_or_init(|| {
        ParallelExecutor::new(
            parallel_worker_count(),
            MAX_PARALLEL_INFLIGHT,
            PARALLEL_WORKER_IDLE,
        )
    })
}

/// False when the queue is full; the caller runs the job serially.
fn submit_parallel_job<F>(job: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    parallel_executor().try_submit(Box::new(job))
}

/// Returns how many were granted. The global cap keeps upstream load bounded however many queries
/// run at once.
fn acquire_parallel_slots(want: usize) -> usize {
    let mut granted = 0;
    for _ in 0..want {
        let prev = PARALLEL_INFLIGHT.fetch_add(1, Ordering::Relaxed);
        if prev >= MAX_PARALLEL_INFLIGHT {
            PARALLEL_INFLIGHT.fetch_sub(1, Ordering::Relaxed);
            break;
        }
        granted += 1;
    }
    granted
}

fn release_parallel_slot() {
    PARALLEL_INFLIGHT.fetch_sub(1, Ordering::Relaxed);
}

/// Releases itself on drop.
struct ParallelSlot;
impl Drop for ParallelSlot {
    fn drop(&mut self) {
        release_parallel_slot();
    }
}

/// Must be secure random: a sequential or predictable ID makes spoofed answers easy to match and
/// lowers the bar for cache poisoning.
fn next_id() -> u16 {
    u16::from_be_bytes(onetdns_core::ephemeral_random_array())
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_proto::{Name, RData, Record, RecordType, ResponseCode};
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
    use std::sync::{Arc, Barrier};

    fn wait_until(timeout: Duration, condition: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        condition()
    }

    #[test]
    fn upstream_connections_send_without_waiting_for_acks() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stream = connect_upstream(
            listener.local_addr().unwrap(),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
        assert!(stream.get_ref().nodelay().unwrap());
    }

    #[test]
    fn parallel_executor_scales_on_demand_and_retires_idle_workers() {
        let executor = ParallelExecutor::new(16, 32, Duration::from_millis(20));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));

        for _ in 0..4 {
            let active = active.clone();
            let peak = peak.clone();
            let completed = completed.clone();
            let release = release.clone();
            assert!(executor.try_submit(Box::new(move || {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                active.fetch_sub(1, Ordering::SeqCst);
                completed.fetch_add(1, Ordering::SeqCst);
            })));
        }

        assert!(wait_until(Duration::from_secs(1), || {
            active.load(Ordering::SeqCst) == 4
        }));
        assert_eq!(peak.load(Ordering::SeqCst), 4);
        assert_eq!(executor.shared.live.load(Ordering::SeqCst), 4);
        release.store(true, Ordering::SeqCst);
        assert!(wait_until(Duration::from_secs(1), || {
            completed.load(Ordering::SeqCst) == 4
        }));
        assert!(wait_until(Duration::from_secs(1), || {
            executor.shared.live.load(Ordering::SeqCst) == 0
        }));
        assert_eq!(executor.shared.idle.load(Ordering::SeqCst), 0);

        let restarted = Arc::new(AtomicUsize::new(0));
        let job_restarted = restarted.clone();
        assert!(executor.try_submit(Box::new(move || {
            job_restarted.fetch_add(1, Ordering::SeqCst);
        })));
        assert!(wait_until(Duration::from_secs(1), || {
            restarted.load(Ordering::SeqCst) == 1
        }));
        assert!(executor.shared.live.load(Ordering::SeqCst) <= 1);
    }

    #[test]
    fn parallel_executor_isolates_job_panics() {
        let executor = ParallelExecutor::new(1, 4, Duration::from_secs(1));
        let completed = Arc::new(AtomicUsize::new(0));
        assert!(executor.try_submit(Box::new(|| panic!("parallel job"))));
        let job_completed = completed.clone();
        assert!(executor.try_submit(Box::new(move || {
            job_completed.fetch_add(1, Ordering::SeqCst);
        })));
        assert!(wait_until(Duration::from_secs(1), || {
            completed.load(Ordering::SeqCst) == 1
        }));
        assert!(executor.shared.live.load(Ordering::SeqCst) <= 1);
    }

    #[test]
    fn authority_single_flight_state_is_bounded_without_breaking_existing_sharing() {
        let mut flights = AuthorityFlights {
            cap: MAX_AUTHORITY_FLIGHTS,
            map: HashedMap::default(),
        };
        for index in 0..MAX_AUTHORITY_FLIGHTS {
            let key = authority_flights().hashed(AuthorityQueryKey {
                server: SocketAddr::from(([192, 0, 2, 1], 53)),
                transport: AuthorityTransport::Udp,
                normalized_wire: index.to_be_bytes().to_vec().into(),
            });
            assert!(acquire_authority_flight(&mut flights, &key).is_some());
        }

        let existing_key = flights.map.keys().next().unwrap().clone();
        let existing = flights.map.get(&existing_key).unwrap().clone();
        let shared = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let (shared, leader) =
                        acquire_authority_flight(&mut flights, &existing_key).unwrap();
                    assert!(!leader);
                    shared
                })
                .join()
                .unwrap()
        });
        assert!(Arc::ptr_eq(&existing, &shared));

        let overflow = authority_flights().hashed(AuthorityQueryKey {
            server: SocketAddr::from(([192, 0, 2, 2], 53)),
            transport: AuthorityTransport::Udp,
            normalized_wire: b"overflow".to_vec().into(),
        });
        assert!(acquire_authority_flight(&mut flights, &overflow).is_none());
        assert_eq!(flights.map.len(), MAX_AUTHORITY_FLIGHTS);
    }

    #[test]
    fn wire_key_matches_message_key_and_collapses_case() {
        let server = SocketAddr::from(([192, 0, 2, 7], 53));
        let upper = query("MiXeD.Example");
        let lower = query("mixed.example");
        let wire_upper = upper.try_encode().unwrap();
        let wire_lower = lower.try_encode().unwrap();

        let by_wire_upper =
            AuthorityQueryKey::from_wire(server, AuthorityTransport::Udp, &wire_upper, true)
                .unwrap();
        let by_wire_lower =
            AuthorityQueryKey::from_wire(server, AuthorityTransport::Udp, &wire_lower, true)
                .unwrap();
        let by_message =
            AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &upper, true).unwrap();
        assert_eq!(by_wire_upper, by_wire_lower);
        assert_eq!(by_wire_upper, by_message);

        let exact_upper =
            AuthorityQueryKey::from_wire(server, AuthorityTransport::Udp, &wire_upper, false)
                .unwrap();
        let exact_lower =
            AuthorityQueryKey::from_wire(server, AuthorityTransport::Udp, &wire_lower, false)
                .unwrap();
        assert_ne!(exact_upper, exact_lower);
        assert_eq!(
            exact_upper,
            AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &upper, false)
                .unwrap()
        );
    }

    #[test]
    /// Waiting on itself would hang.
    fn same_thread_leader_flight_is_bypassed_not_joined() {
        let server = SocketAddr::from(([192, 0, 2, 1], 53));
        let request = Message::query(1, Name::from_str("nest.example").unwrap(), RecordType::A);
        let key = authority_flights().hashed(
            AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &request, true)
                .unwrap(),
        );
        let unbounded = || AuthorityFlights {
            cap: usize::MAX,
            map: HashedMap::default(),
        };
        let mut flights = unbounded();

        let (leader_flight, leader) = acquire_authority_flight(&mut flights, &key).unwrap();
        assert!(leader);

        assert!(acquire_authority_flight(&mut flights, &key).is_none());
        assert_eq!(leader_flight.waiters.load(Ordering::SeqCst), 0);

        let other = std::thread::spawn(move || {
            let mut flights = unbounded();
            let request =
                Message::query(2, Name::from_str("cross.example").unwrap(), RecordType::A);
            let key = authority_flights().hashed(
                AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &request, true)
                    .unwrap(),
            );
            let _ = acquire_authority_flight(&mut flights, &key).unwrap();
            (flights, key)
        });
        let (mut flights, key) = other.join().unwrap();
        let (cross_flight, leader) = acquire_authority_flight(&mut flights, &key).unwrap();
        assert!(!leader);
        assert_eq!(cross_flight.waiters.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn oversized_authority_queries_bypass_global_single_flight_state() {
        let server = SocketAddr::from(([192, 0, 2, 1], 53));
        let mut request =
            Message::query(1, Name::from_str("large.example").unwrap(), RecordType::A);
        request.additionals.push(Record::new(
            Name::root(),
            0,
            RData::Unknown(65_000, vec![0; MAX_AUTHORITY_FLIGHT_KEY_BYTES + 1]),
        ));
        assert!(
            AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &request, true)
                .is_none()
        );
    }

    #[test]
    fn authority_single_flight_key_preserves_raw_qname_octets() {
        let server = SocketAddr::from(([192, 0, 2, 1], 53));
        let request = |id, label| {
            Message::query(
                id,
                Name::from_labels(vec![vec![label]]).unwrap(),
                RecordType::A,
            )
        };

        let first = AuthorityQueryKey::from_request(
            server,
            AuthorityTransport::Udp,
            &request(1, 0xff),
            true,
        )
        .unwrap();
        let second = AuthorityQueryKey::from_request(
            server,
            AuthorityTransport::Udp,
            &request(2, 0xfe),
            true,
        )
        .unwrap();
        assert_ne!(first, second);

        let upper = Message::query(3, Name::from_str("WWW.example").unwrap(), RecordType::A);
        let lower = Message::query(4, Name::from_str("www.EXAMPLE").unwrap(), RecordType::A);
        assert_eq!(
            AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &upper, true),
            AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &lower, true)
        );
    }

    #[test]
    fn extreme_timeout_cannot_overflow_instant_deadline() {
        let before = Instant::now();
        let deadline = deadline_after(Duration::MAX);
        assert!(deadline >= before);
        assert!(deadline <= Instant::now());
    }

    #[test]
    /// A single port makes spoofing easier to match.
    fn udp_socket_pool_grows_to_distinct_ports_before_reusing() {
        let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let mut ports = std::collections::HashSet::new();
        for _ in 0..UDP_SOCKET_POOL_SIZE {
            let socket = take_pooled_udp_socket(bind, false).unwrap();
            assert_eq!(socket.uses, 1, "상한 전에는 매번 새 소켓을 바인드한다");
            ports.insert(socket.sock.local_addr().unwrap().port());
            return_pooled_udp_socket(bind, socket);
        }
        assert_eq!(
            ports.len(),
            UDP_SOCKET_POOL_SIZE,
            "보유 포트가 서로 달라야 질의별 선택에 엔트로피가 생긴다"
        );

        let socket = take_pooled_udp_socket(bind, false).unwrap();
        assert!(socket.uses >= 2, "상한 후에는 보유 소켓을 재사용");
        assert!(ports.contains(&socket.sock.local_addr().unwrap().port()));
        return_pooled_udp_socket(bind, socket);
    }

    #[test]
    fn a_pooled_socket_is_handed_out_in_the_mode_asked_for() {
        let bind: SocketAddr = "127.0.0.4:0".parse().unwrap();
        let mut buf = [0u8; 16];
        let sockets: Vec<_> = (0..UDP_SOCKET_POOL_SIZE)
            .map(|_| take_pooled_udp_socket(bind, true).unwrap())
            .collect();
        for socket in &sockets {
            assert_eq!(
                socket.sock.recv_from(&mut buf).unwrap_err().kind(),
                ErrorKind::WouldBlock,
                "논블로킹으로 달라고 했는데 기다렸습니다"
            );
        }
        for socket in sockets {
            return_pooled_udp_socket(bind, socket);
        }

        let socket = take_pooled_udp_socket(bind, false).unwrap();
        assert!(socket.uses >= 2, "풀에 돌려준 소켓을 다시 받지 못했습니다");
        socket
            .sock
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let started = Instant::now();
        assert!(socket.sock.recv_from(&mut buf).is_err());
        assert!(
            started.elapsed() >= Duration::from_millis(40),
            "논블로킹으로 쓴 소켓이 블로킹으로 돌아오지 않았습니다"
        );
    }

    #[test]
    fn cached_receive_timeout_never_outlives_the_deadline() {
        let ms = Duration::from_millis;

        assert!(!rcv_timeout_reusable(None, ms(2000)));

        assert!(rcv_timeout_reusable(Some(ms(2000)), ms(2000)));
        assert!(rcv_timeout_reusable(
            Some(ms(2000)),
            ms(2000) + Duration::from_micros(900)
        ));

        assert!(!rcv_timeout_reusable(Some(ms(2000)), ms(1999)));

        assert!(!rcv_timeout_reusable(Some(ms(500)), ms(2000)));

        assert!(!rcv_timeout_reusable(
            Some(ms(2000)),
            Duration::from_micros(10)
        ));
    }

    #[test]
    fn udp_socket_pool_retires_by_use_count() {
        let bind: SocketAddr = "127.0.0.2:0".parse().unwrap();
        let mut socket = take_pooled_udp_socket(bind, false).unwrap();

        socket.uses = UDP_SOCKET_POOL_MAX_USES;
        return_pooled_udp_socket(bind, socket);
        let next = take_pooled_udp_socket(bind, false).unwrap();
        assert_eq!(next.uses, 1, "수명 소진 후 새 소켓");
        drop(next);
    }

    #[test]
    fn failed_exchange_does_not_leak_pool_capacity() {
        let bind: SocketAddr = "127.0.0.3:0".parse().unwrap();

        for _ in 0..(UDP_SOCKET_POOL_SIZE * 2) {
            let socket = take_pooled_udp_socket(bind, false).unwrap();
            assert_eq!(socket.uses, 1, "실패가 반복되면 매번 새 포트");
            discard_pooled_udp_socket(bind, socket);
        }
        let owned = UDP_SOCKET_POOL.with(|pool| pool.borrow().get(&bind).map_or(0, |e| e.owned));
        assert_eq!(owned, 0, "보유 수가 새지 않는다");
    }

    #[test]
    fn kept_sockets_stop_at_the_limit_and_free_their_count() {
        let count = AtomicUsize::new(0);
        assert!((0..3).all(|_| reserve_within(&count, 3)));
        assert!(
            !reserve_within(&count, 3),
            "상한을 넘어 소켓을 보관했습니다"
        );
        assert_eq!(count.load(Ordering::Relaxed), 3);
        count.fetch_sub(1, Ordering::Relaxed);
        assert!(
            reserve_within(&count, 3),
            "돌려받은 몫을 다시 쓰지 못했습니다"
        );
    }

    #[test]
    fn exchange_threads_stop_at_the_bound_and_free_their_slot() {
        static THREADS: AtomicUsize = AtomicUsize::new(0);
        let (release, hold) = std::sync::mpsc::channel::<()>();
        assert!(authority_query::spawn_exchange(&THREADS, 1, move || {
            let _ = hold.recv();
        }));
        assert!(
            !authority_query::spawn_exchange(&THREADS, 1, || {}),
            "상한을 넘어 교환 스레드를 띄웠습니다"
        );
        drop(release);
        assert!(
            wait_until(Duration::from_secs(5), || THREADS.load(Ordering::Relaxed)
                == 0),
            "끝난 교환 스레드가 자리를 돌려주지 않았습니다"
        );
        assert!(authority_query::spawn_exchange(&THREADS, 1, || {}));
    }

    #[test]
    fn malformed_in_memory_query_is_never_sent_as_servfail_wire() {
        let server = SocketAddr::from(([127, 0, 0, 1], 9));
        let mut request = query("malformed.example");
        request.header.rcode = 0x1000;

        let forwarder = Forwarder::new(vec![server], Duration::from_millis(50));
        assert!(matches!(
            forwarder.resolve(&request),
            Err(ForwardError::BadResponse)
        ));
        assert!(matches!(
            query_server(server, &request, Duration::from_millis(50)),
            Err(ForwardError::BadResponse)
        ));
    }

    #[test]
    fn non_final_observation_counters_stay_bounded() {
        let mut counts = HashMap::new();
        for port in 1..=MAX_NON_FINAL_COUNTERS as u16 {
            increment_non_final_count(
                &mut counts,
                (
                    Endpoint::Direct(SocketAddr::from(([192, 0, 2, 1], port))),
                    RespClass::Retryable,
                ),
            );
        }
        assert_eq!(counts.len(), MAX_NON_FINAL_COUNTERS);
        let new_key = (
            Endpoint::Direct(SocketAddr::from(([192, 0, 2, 2], 53))),
            RespClass::Incomplete,
        );
        assert_eq!(increment_non_final_count(&mut counts, new_key.clone()), 1);
        assert_eq!(counts.len(), MAX_NON_FINAL_COUNTERS);
        assert_eq!(increment_non_final_count(&mut counts, new_key), 2);
    }

    #[test]
    /// Otherwise it would connect to an address someone slipped in.
    fn bootstrap_accepts_only_the_queried_cname_chain() {
        let start = Name::from_str("resolver.example").unwrap();
        let target = Name::from_str("edge.example").unwrap();
        let unrelated = Name::from_str("attacker.example").unwrap();
        let mut response = Message::default();
        response.header.response = true;
        response.answers.push(Record::new(
            unrelated,
            60,
            RData::A(Ipv4Addr::new(203, 0, 113, 66)),
        ));
        response
            .answers
            .push(Record::new(start.clone(), 7, RData::Cname(target.clone())));
        response.answers.push(Record::new(
            target,
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 53)),
        ));

        let (address, cname) = bootstrap_answer(&response, &start, RecordType::A);
        assert_eq!(address, Some(("192.0.2.53".parse().unwrap(), 7)));
        let (cname, ttl) = cname.unwrap();
        assert_eq!(cname.to_ascii_lower(), "edge.example");
        assert_eq!(ttl, 7);

        response.answers.remove(1);
        response.answers.remove(1);
        assert_eq!(
            bootstrap_answer(&response, &start, RecordType::A),
            (None, None)
        );
    }

    #[test]
    fn bootstrap_rejects_conflicting_alias_data() {
        let start = Name::from_str("resolver.example").unwrap();
        let first = Name::from_str("one.example").unwrap();
        let second = Name::from_str("two.example").unwrap();
        let mut response = Message::default();
        response.header.response = true;
        response
            .answers
            .push(Record::new(start.clone(), 60, RData::Cname(first)));
        response
            .answers
            .push(Record::new(start.clone(), 60, RData::Cname(second)));
        assert_eq!(
            bootstrap_answer(&response, &start, RecordType::A),
            (None, None)
        );

        response.answers.truncate(1);
        response.answers.push(Record::new(
            start.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 53)),
        ));
        assert_eq!(
            bootstrap_answer(&response, &start, RecordType::A),
            (None, None)
        );
    }

    #[test]
    fn bootstrap_timeout_is_an_overall_deadline() {
        let started = Instant::now();
        assert!(resolve_via_bootstrap(
            "resolver.example",
            &["192.0.2.1".parse().unwrap()],
            Duration::ZERO,
        )
        .is_none());
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[derive(Clone, Copy, PartialEq)]
    enum AfterAnswer {
        AnswerAgain,
        Close,
        /// Keeps the connection open and reads later queries without answering them.
        Ignore,
    }

    /// TCP server answering queries with an empty response. Returns the address and the number of
    /// connections accepted.
    fn spawn_tcp_answerer(after: AfterAnswer) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = accepted.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().map_while(Result::ok) {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut answered = false;
                std::thread::spawn(move || loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).is_err() {
                        return;
                    }
                    let mut wire = vec![0; u16::from_be_bytes(len) as usize];
                    if stream.read_exact(&mut wire).is_err() {
                        return;
                    }
                    if answered && after == AfterAnswer::Ignore {
                        continue;
                    }
                    let request = Message::parse(&wire).unwrap();
                    let mut response = Message::default();
                    response.header.id = request.header.id;
                    response.header.response = true;
                    response.questions = request.questions.clone();
                    let wire = response.try_encode().unwrap();
                    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&wire);
                    if stream.write_all(&framed).is_err() || after == AfterAnswer::Close {
                        return;
                    }
                    answered = true;
                });
            }
        });
        (addr, accepted)
    }

    fn ask_over_tcp(addr: SocketAddr, id: u16) -> Result<Message, ForwardError> {
        let request = Message::query(id, Name::from_str("pool.example").unwrap(), RecordType::A);
        let wire = request.try_encode().unwrap();
        tcp_exchange(addr, &wire, id, &request, Duration::from_secs(2))
    }

    #[test]
    /// A new connection costs another handshake round trip, which every query pays on networks
    /// where UDP 53 is blocked and authoritative servers are asked over TCP.
    fn tcp_exchange_reuses_the_connection_to_the_same_server() {
        let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
        ask_over_tcp(addr, 0x7001).expect("첫 질의");
        ask_over_tcp(addr, 0x7002).expect("둘째 질의");
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[test]
    /// Authoritative servers may close idle connections within seconds; if a closed kept connection
    /// failed the query or waited for the timeout, reuse would do harm.
    fn tcp_exchange_retries_on_a_new_connection_when_the_kept_one_was_closed() {
        let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::Close);
        ask_over_tcp(addr, 0x7003).expect("첫 질의");
        std::thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        ask_over_tcp(addr, 0x7004).expect("둘째 질의");
        assert!(started.elapsed() < Duration::from_millis(300));
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[test]
    /// Some authoritative servers acknowledge a second query on a connection but never answer it.
    /// Once one does, its later queries go on new connections instead of waiting on a kept one.
    fn tcp_exchange_stops_reusing_connections_a_server_leaves_unanswered() {
        let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::Ignore);
        ask_over_tcp(addr, 0x7005).expect("첫 질의");
        ask_over_tcp(addr, 0x7006).expect("답하지 않으면 새 연결로 다시 물어야 합니다");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        let started = Instant::now();
        ask_over_tcp(addr, 0x7007).expect("셋째 질의");
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "이어 둔 연결을 기다리지 않아야 합니다"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn idle_pool_keeps_no_connection_for_a_server_that_left_one_unanswered() {
        let shards = Sharded::new(1, |_| ());
        let key = |key: usize| shards.hashed(key);
        let mut pool: IdlePool<usize, usize> = IdlePool::new(IDLE_TOTAL, NO_REUSE_MAX);
        pool.put(key(1), 10);
        pool.put(key(2), 20);
        assert_eq!(pool.stop_reusing(&key(1)).len(), 1);
        assert_eq!(pool.total, 1);
        assert_eq!(pool.put(key(1), 11), Some(11));
        assert!(pool.pop(&key(1)).is_none());
        assert_eq!(pool.pop(&key(2)).map(|idle| idle.conn), Some(20));

        *pool.no_reuse.get_mut(&key(1)).unwrap() -= NO_REUSE_FOR;
        pool.sweep(|_| true);
        assert_eq!(pool.put(key(1), 12), None);
        assert_eq!(
            pool.pop(&key(1)).map(|idle| idle.conn),
            Some(12),
            "기한이 지나면 다시 보관합니다"
        );

        for server in 0..NO_REUSE_MAX + 10 {
            pool.stop_reusing(&key(server));
        }
        assert_eq!(pool.no_reuse.len(), NO_REUSE_MAX);
    }

    #[test]
    fn idle_pool_skips_connections_the_server_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let open = TcpStream::connect(addr).unwrap();
        let _server_side = listener.accept().unwrap();
        let closed = TcpStream::connect(addr).unwrap();
        drop(listener.accept().unwrap());
        // A TLS server sends its close notice before ending the connection.
        let notified = TcpStream::connect(addr).unwrap();
        let (mut notifier, _) = listener.accept().unwrap();
        notifier.write_all(&[21, 3, 3, 0, 2, 1, 0]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while (peer_open(&closed) || peer_open(&notified)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(peer_open(&open));
        assert!(!peer_open(&closed));
        assert!(!peer_open(&notified));

        let pool = SharedIdle::new(peer_open);
        pool.put(1, open);
        pool.put(1, closed);
        let kept = pool.take(&1).expect("the connection still open");
        assert!(peer_open(&kept));
        assert!(pool.take(&1).is_none());

        pool.put(2, kept);
        pool.put(3, notified);
        pool.sweep();
        let left: usize = pool.shards.each().map(|shard| shard.total).sum();
        assert_eq!(left, 1, "닫힌 연결을 주기적으로 닫아야 합니다");
        assert!(pool.take(&2).is_some());
    }

    #[test]
    fn idle_pool_at_its_cap_drops_the_connection_unused_longest() {
        let shards = Sharded::new(1, |_| ());
        let key = |key: usize| shards.hashed(key);
        let mut pool: IdlePool<usize, usize> = IdlePool::new(IDLE_TOTAL, NO_REUSE_MAX);
        for server in 0..IDLE_TOTAL {
            assert_eq!(pool.put(key(server), server), None);
        }
        pool.idle.get_mut(&key(7)).unwrap()[0].last_used -= Duration::from_secs(1);
        assert_eq!(pool.put(key(IDLE_TOTAL), IDLE_TOTAL), Some(7));
        assert_eq!(pool.total, IDLE_TOTAL);
        assert!(pool.pop(&key(7)).is_none());
        assert_eq!(
            pool.pop(&key(IDLE_TOTAL)).map(|idle| idle.conn),
            Some(IDLE_TOTAL)
        );
        assert_eq!(pool.pop(&key(0)).map(|idle| idle.conn), Some(0));

        let shared: SharedIdle<usize, usize> = SharedIdle::new(|_| true);
        for key in 0..IDLE_TOTAL * 4 {
            shared.put(key, key);
        }
        let kept: usize = shared.shards.each().map(|shard| shard.total).sum();
        assert!(
            kept <= IDLE_TOTAL,
            "샤드로 나눠도 보관하는 연결은 IDLE_TOTAL 을 넘지 않아야 합니다: {kept}"
        );
    }

    #[test]
    fn shared_idle_closes_connections_outside_the_shard_lock() {
        struct Conn {
            key: usize,
            open: bool,
        }
        static POOL: OnceLock<SharedIdle<usize, Conn>> = OnceLock::new();
        static CLOSED: AtomicUsize = AtomicUsize::new(0);
        static UNDER_LOCK: AtomicUsize = AtomicUsize::new(0);
        impl Drop for Conn {
            fn drop(&mut self) {
                CLOSED.fetch_add(1, Ordering::Relaxed);
                let shards = &POOL.get().expect("the pool exists").shards;
                if shards.try_lock_hashed(shards.hash(&self.key)).is_none() {
                    UNDER_LOCK.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let pool = POOL.get_or_init(|| SharedIdle::new(|conn: &Conn| conn.open));
        let conn = |key, open| Conn { key, open };

        pool.put(0, conn(0, false));
        assert!(pool.take(&0).is_none(), "닫힌 연결은 꺼내지 않습니다");
        for _ in 0..=IDLE_PER_SERVER {
            pool.put(1, conn(1, true));
        }
        pool.stop_reusing(&1);
        for key in 2..IDLE_TOTAL * 4 {
            pool.put(key, conn(key, key % 2 == 0));
        }
        let before_sweep = CLOSED.load(Ordering::Relaxed);
        pool.sweep();
        assert!(CLOSED.load(Ordering::Relaxed) > before_sweep);
        assert_eq!(
            UNDER_LOCK.load(Ordering::Relaxed),
            0,
            "샤드 락을 쥔 채 연결을 닫았습니다"
        );
    }

    #[test]
    fn tcp_slow_drip_cannot_extend_query_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).unwrap();
            let mut wire = vec![0; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut wire).unwrap();
            let request = Message::parse(&wire).unwrap();
            let mut response = Message::default();
            response.header.id = request.header.id;
            response.header.response = true;
            response.questions = request.questions.clone();
            let wire = response.try_encode().unwrap();
            stream
                .write_all(&(wire.len() as u16).to_be_bytes())
                .unwrap();
            for byte in wire {
                if stream.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });

        let request = Message::query(
            0x5151,
            Name::from_str("slow.example").unwrap(),
            RecordType::A,
        );
        let wire = request.try_encode().unwrap();
        let started = Instant::now();
        let result = tcp_exchange(
            addr,
            &wire,
            request.header.id,
            &request,
            Duration::from_millis(120),
        );
        assert!(matches!(result, Err(ForwardError::Timeout)));
        assert!(started.elapsed() < Duration::from_millis(500));
        server.join().unwrap();
    }

    #[test]
    fn invalid_udp_flood_cannot_extend_query_deadline() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, client) = socket.recv_from(&mut buf).unwrap();
            let request = Message::parse(&buf[..len]).unwrap();
            let mut response = Message::default();
            response.header.id = request.header.id.wrapping_add(1);
            response.header.response = true;
            response.questions = request.questions.clone();
            let wire = response.try_encode().unwrap();
            let until = Instant::now() + Duration::from_millis(500);
            while Instant::now() < until {
                let _ = socket.send_to(&wire, client);
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let request = Message::query(
            0x6161,
            Name::from_str("flood.example").unwrap(),
            RecordType::A,
        );
        let started = Instant::now();
        let result = query_server(addr, &request, Duration::from_millis(120));
        assert!(matches!(result, Err(ForwardError::Timeout)));
        assert!(started.elapsed() < Duration::from_millis(350));
        server.join().unwrap();
    }

    #[test]
    fn failover_strategies_share_one_overall_deadline() {
        fn blackholes(count: usize) -> Vec<SocketAddr> {
            (0..count)
                .map(|_| {
                    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                    let address = socket.local_addr().unwrap();
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 512];
                        while socket.recv_from(&mut buf).is_ok() {}
                    });
                    address
                })
                .collect()
        }

        for strategy in [
            Strategy::Sequential,
            Strategy::RoundRobin,
            Strategy::QueryStatistics,
            Strategy::Parallel,
        ] {
            let mut forwarder =
                Forwarder::new(blackholes(3), Duration::from_millis(150)).with_strategy(strategy);
            if strategy == Strategy::Parallel {
                forwarder = forwarder.with_parallel_limit(1);
            }
            let started = Instant::now();
            let result = forwarder.resolve(&query("overall-deadline.example"));
            assert!(matches!(result, Err(ForwardError::Timeout)));
            assert!(
                started.elapsed() < Duration::from_millis(350),
                "{strategy:?} exceeded overall deadline: {:?}",
                started.elapsed()
            );
        }
    }

    #[test]
    fn query_source_bind_selection() {
        let v4srv: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let v6srv: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();

        assert_eq!(pick_bind(v4srv, None, None).ip(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(pick_bind(v6srv, None, None).ip(), Ipv6Addr::UNSPECIFIED);

        let s4 = Ipv4Addr::new(10, 1, 2, 3);
        assert_eq!(pick_bind(v4srv, Some(s4), None).ip(), s4);

        assert_eq!(pick_bind(v6srv, Some(s4), None).ip(), Ipv6Addr::UNSPECIFIED);

        assert_eq!(pick_bind(v4srv, Some(s4), None).port(), 0);
    }

    fn answer_for(req: &Message, ip: Ipv4Addr) -> Message {
        let mut m = Message::default();
        m.header.id = req.header.id;
        m.header.response = true;
        m.header.recursion_available = true;
        m.questions = req.questions.clone();
        if let Some(q) = req.questions.first() {
            m.answers
                .push(Record::new(q.name.clone(), 60, RData::A(ip)));
        }
        m
    }

    fn mock_udp(ip: Ipv4Addr) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                if let Ok(req) = Message::parse(&buf[..n]) {
                    let _ = sock.send_to(&answer_for(&req, ip).try_encode().unwrap(), from);
                }
            }
        });
        addr
    }

    fn mock_udp_empty(rcode: u16, delay: Duration) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                if let Ok(req) = Message::parse(&buf[..n]) {
                    if !delay.is_zero() {
                        std::thread::sleep(delay);
                    }
                    let mut response = Message::default();
                    response.header.id = req.header.id;
                    response.header.response = true;
                    response.header.recursion_available = true;
                    response.header.rcode = rcode;
                    response.questions = req.questions.clone();
                    let _ = sock.send_to(&response.try_encode().unwrap(), from);
                }
            }
        });
        addr
    }

    fn mock_udp_cname_only() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                if let Ok(req) = Message::parse(&buf[..n]) {
                    let mut response = Message::default();
                    response.header.id = req.header.id;
                    response.header.response = true;
                    response.header.recursion_available = true;
                    response.questions = req.questions.clone();
                    if let Some(question) = req.questions.first() {
                        response.answers.push(Record::new(
                            question.name.clone(),
                            60,
                            RData::Cname(Name::from_str("target.example").unwrap()),
                        ));
                    }
                    let _ = sock.send_to(&response.try_encode().unwrap(), from);
                }
            }
        });
        addr
    }

    fn query(name: &str) -> Message {
        Message::query(0xBEEF, Name::from_str(name).unwrap(), RecordType::A)
    }

    #[test]
    fn stats_recorded_for_all_strategies() {
        let good = mock_udp(Ipv4Addr::new(9, 9, 9, 9));
        for strategy in [
            Strategy::Sequential,
            Strategy::RoundRobin,
            Strategy::Parallel,
            Strategy::QueryStatistics,
        ] {
            let fwd = Forwarder::new(vec![good], Duration::from_secs(3)).with_strategy(strategy);
            let stats = fwd.stats_handle();
            fwd.resolve(&query("stat.test")).unwrap();
            fwd.resolve(&query("stat2.test")).unwrap();
            let snap = stats.snapshot();
            assert_eq!(snap.len(), 1);
            assert_eq!(snap[0].queries, 2, "{strategy:?} 질의 수 기록");
            assert_eq!(snap[0].ok, 2, "{strategy:?} 성공 기록");
            assert_eq!(snap[0].fail, 0);
            assert!(snap[0].ewma_ms >= 0.0);
            assert_eq!(snap[0].label, good.to_string());
        }
    }

    #[test]
    fn stats_seed_carries_over_by_label_without_clobbering_live() {
        let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
        let old = Forwarder::new(vec![good], Duration::from_secs(3));
        old.record_upstream_result(0, Duration::from_millis(10), true);
        let prev = old.stats_handle().snapshot();
        assert_eq!(prev[0].queries, 1);

        let fresh = Forwarder::new(vec![good], Duration::from_secs(3));
        fresh.stats_handle().seed(&prev);
        let snap = fresh.stats_handle().snapshot();
        assert_eq!(snap[0].queries, 1, "이전 통계 승계");
        assert_eq!(snap[0].ok, 1);

        let other: SocketAddr = "127.0.0.1:53002".parse().unwrap();
        let unrelated = Forwarder::new(vec![other], Duration::from_secs(3));
        unrelated.stats_handle().seed(&prev);
        assert_eq!(unrelated.stats_handle().snapshot()[0].queries, 0);

        let live = Forwarder::new(vec![good], Duration::from_secs(3));
        live.record_upstream_result(0, Duration::from_millis(20), true);
        live.record_upstream_result(0, Duration::from_millis(30), true);
        live.stats_handle().seed(&prev);
        assert_eq!(live.stats_handle().snapshot()[0].queries, 2, "라이브 우선");
    }

    #[test]
    fn added_counts_sum_and_the_latency_average_stays_with_own_samples() {
        let good: SocketAddr = "127.0.0.1:53001".parse().unwrap();
        let elsewhere = Forwarder::new(vec![good], Duration::from_secs(3));
        elsewhere.record_upstream_result(0, Duration::from_millis(100), true);
        elsewhere.record_upstream_result(0, Duration::from_millis(100), false);
        let observed = elsewhere.stats_handle().snapshot();

        let idle = Forwarder::new(vec![good], Duration::from_secs(3));
        idle.stats_handle().add(&observed);
        let snap = idle.stats_handle().snapshot();
        assert_eq!((snap[0].queries, snap[0].ok, snap[0].fail), (2, 1, 1));
        assert_eq!(snap[0].ewma_ms, observed[0].ewma_ms);

        let live = Forwarder::new(vec![good], Duration::from_secs(3));
        live.record_upstream_result(0, Duration::from_millis(10), true);
        let own = live.stats_handle().snapshot()[0].ewma_ms;
        live.stats_handle().add(&observed);
        let snap = live.stats_handle().snapshot();
        assert_eq!((snap[0].queries, snap[0].ok, snap[0].fail), (3, 2, 1));
        assert_eq!(snap[0].ewma_ms, own);
    }

    #[test]
    fn stats_record_failures_on_unreachable_upstream() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = blackhole.local_addr().unwrap();
        let fwd = Forwarder::new(vec![addr], Duration::from_millis(80));
        let stats = fwd.stats_handle();
        assert!(fwd.resolve(&query("dead.test")).is_err());
        let snap = stats.snapshot();
        assert_eq!(snap[0].queries, 1);
        assert_eq!(snap[0].fail, 1);
        assert_eq!(snap[0].ok, 0);
    }

    #[test]
    fn forwards_udp() {
        let up = mock_udp(Ipv4Addr::new(5, 6, 7, 8));
        let fwd = Forwarder::new(vec![up], Duration::from_secs(2));
        let resp = fwd.resolve(&query("a.example.com")).unwrap();
        assert_eq!(resp.header.id, 0xBEEF);
        assert!(resp.header.response);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(5, 6, 7, 8)),
            other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    }

    #[test]
    fn concurrent_identical_authority_queries_share_one_exchange() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap();
        let exchanges = Arc::new(AtomicUsize::new(0));
        let server_exchanges = exchanges.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                let Ok(request) = Message::parse(&buf[..n]) else {
                    continue;
                };
                server_exchanges.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(150));
                let response = answer_for(&request, Ipv4Addr::new(198, 51, 100, 53));
                let _ = socket.send_to(&response.try_encode().unwrap(), from);
            }
        });

        let start = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for id in [0x2001, 0x2002] {
            let start = start.clone();
            handles.push(std::thread::spawn(move || {
                let request = Message::query(id, Name::from_str("com").unwrap(), RecordType::NS);
                start.wait();
                query_server(server, &request, Duration::from_secs(2)).unwrap()
            }));
        }

        start.wait();
        let responses: Vec<Message> = handles
            .into_iter()
            .map(|handle| handle.join().expect("authority worker"))
            .collect();

        assert_eq!(exchanges.load(Ordering::SeqCst), 1);
        assert_eq!(responses[0].header.id, 0x2001);
        assert_eq!(responses[1].header.id, 0x2002);
    }

    #[test]
    fn waiting_follower_is_still_woken_when_leader_completes() {
        let flight = Arc::new(AuthorityFlight::new());
        let follower_flight = flight.clone();

        flight.waiters.fetch_add(1, Ordering::SeqCst);

        let follower = std::thread::spawn(move || {
            follower_flight
                .wait(Duration::from_secs(5))
                .expect("리더 완료로 깨어나야")
                .header
                .id
        });

        std::thread::sleep(Duration::from_millis(150));
        let mut answer = Message::default();
        answer.header.id = 0x4242;
        flight.complete(Ok(answer));

        assert_eq!(follower.join().expect("팔로워 스레드"), 0x4242);
    }

    #[test]
    fn completion_without_waiters_is_still_observed_by_late_callers() {
        let flight = AuthorityFlight::new();
        let mut answer = Message::default();
        answer.header.id = 0x5151;
        flight.complete(Ok(answer));

        assert_eq!(flight.waiters.load(Ordering::SeqCst), 0);
        let seen = flight.wait(Duration::from_millis(50)).expect("즉시 관측");
        assert_eq!(seen.header.id, 0x5151);
    }

    #[test]
    /// Lowercasing would remove the spoofing defense.
    fn case_sensitive_authority_queries_do_not_collapse_or_rewrite_questions() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap();
        let exchanges = Arc::new(AtomicUsize::new(0));
        let server_exchanges = exchanges.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                let Ok(request) = Message::parse(&buf[..n]) else {
                    continue;
                };
                server_exchanges.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(50));
                let response = answer_for(&request, Ipv4Addr::new(198, 51, 100, 54));
                let _ = socket.send_to(&response.try_encode().unwrap(), from);
            }
        });

        let start = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for (id, name) in [(0x3001, "MiXeD.Example"), (0x3002, "mIxEd.Example")] {
            let start = start.clone();
            handles.push(std::thread::spawn(move || {
                let request = query(name);
                let mut request = request;
                request.header.id = id;
                start.wait();
                (
                    request.clone(),
                    query_server_case_sensitive(server, &request, Duration::from_secs(2)).unwrap(),
                )
            }));
        }

        start.wait();
        let pairs = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(exchanges.load(Ordering::SeqCst), 2);
        for (request, response) in pairs {
            assert_eq!(
                request.questions[0].name.labels(),
                response.questions[0].name.labels()
            );
        }
    }

    #[test]
    fn case_sensitive_authority_query_rejects_case_mismatch() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            if let Ok((n, from)) = socket.recv_from(&mut buf) {
                let request = Message::parse(&buf[..n]).unwrap();
                let mut response = answer_for(&request, Ipv4Addr::new(198, 51, 100, 55));
                response.questions[0].name =
                    Name::from_str(&response.questions[0].name.to_ascii_lower()).unwrap();
                let _ = socket.send_to(&response.try_encode().unwrap(), from);
                std::thread::sleep(Duration::from_millis(50));
            }
        });

        let request = query("MiXeD.Example");
        assert!(matches!(
            query_server_case_sensitive(server, &request, Duration::from_secs(1)),
            Err(ForwardError::BadResponse)
        ));
    }

    #[test]
    fn case_sensitive_authority_query_ignores_mismatch_before_valid_response() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, from) = socket.recv_from(&mut buf).unwrap();
            let request = Message::parse(&buf[..n]).unwrap();
            let mut mismatch = answer_for(&request, Ipv4Addr::new(198, 51, 100, 56));
            mismatch.questions[0].name =
                Name::from_str(&mismatch.questions[0].name.to_ascii_lower()).unwrap();
            socket
                .send_to(&mismatch.try_encode().unwrap(), from)
                .unwrap();
            std::thread::sleep(Duration::from_millis(10));
            socket
                .send_to(
                    &answer_for(&request, Ipv4Addr::new(198, 51, 100, 57))
                        .try_encode()
                        .unwrap(),
                    from,
                )
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });

        let request = query("MiXeD.Example");
        let response =
            query_server_case_sensitive(server, &request, Duration::from_secs(1)).unwrap();
        assert_eq!(
            response.questions[0].name.labels(),
            request.questions[0].name.labels()
        );
        assert!(matches!(
            &response.answers[0].rdata,
            RData::A(ip) if *ip == Ipv4Addr::new(198, 51, 100, 57)
        ));
        worker.join().unwrap();
    }

    #[test]
    fn case_merged_authority_queries_collapse_across_case_and_keep_caller_case() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap();
        let exchanges = Arc::new(AtomicUsize::new(0));
        let server_exchanges = exchanges.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = socket.recv_from(&mut buf) {
                let Ok(request) = Message::parse(&buf[..n]) else {
                    continue;
                };
                server_exchanges.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(150));
                let response = answer_for(&request, Ipv4Addr::new(198, 51, 100, 58));
                let _ = socket.send_to(&response.try_encode().unwrap(), from);
            }
        });

        let start = Arc::new(Barrier::new(3));
        let mut handles = Vec::new();
        for (id, name) in [(0x4001u16, "MiXeD.Example"), (0x4002, "mIxEd.Example")] {
            let start = start.clone();
            handles.push(std::thread::spawn(move || {
                let mut request = query(name);
                request.header.id = id;
                start.wait();
                (
                    request.clone(),
                    query_server_case_merged(server, &request, Duration::from_secs(2)).unwrap(),
                )
            }));
        }
        start.wait();
        let pairs: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();

        assert_eq!(exchanges.load(Ordering::SeqCst), 1);
        for (request, response) in pairs {
            assert_eq!(request.header.id, response.header.id);
            assert_eq!(
                request.questions[0].name.labels(),
                response.questions[0].name.labels()
            );
        }
    }

    #[test]
    fn case_merged_authority_query_ignores_forged_lowercase_echo() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, from) = socket.recv_from(&mut buf).unwrap();
            let request = Message::parse(&buf[..n]).unwrap();
            let mut forged = answer_for(&request, Ipv4Addr::new(198, 51, 100, 59));
            forged.questions[0].name =
                Name::from_str(&forged.questions[0].name.to_ascii_lower()).unwrap();
            socket.send_to(&forged.try_encode().unwrap(), from).unwrap();
            std::thread::sleep(Duration::from_millis(10));
            socket
                .send_to(
                    &answer_for(&request, Ipv4Addr::new(198, 51, 100, 60))
                        .try_encode()
                        .unwrap(),
                    from,
                )
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });

        let request = query("MiXeD.Example");
        let response = query_server_case_merged(server, &request, Duration::from_secs(1)).unwrap();

        assert!(matches!(
            &response.answers[0].rdata,
            RData::A(ip) if *ip == Ipv4Addr::new(198, 51, 100, 60)
        ));
        worker.join().unwrap();
    }

    #[test]
    fn udp_query_ignores_valid_looking_response_from_wrong_source() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = socket.local_addr().unwrap();
        let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
        let worker = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, client) = socket.recv_from(&mut buf).unwrap();
            let request = Message::parse(&buf[..n]).unwrap();
            attacker
                .send_to(
                    &answer_for(&request, Ipv4Addr::new(203, 0, 113, 66))
                        .try_encode()
                        .unwrap(),
                    client,
                )
                .unwrap();
            std::thread::sleep(Duration::from_millis(10));
            socket
                .send_to(
                    &answer_for(&request, Ipv4Addr::new(203, 0, 113, 67))
                        .try_encode()
                        .unwrap(),
                    client,
                )
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });

        let response =
            query_server(server, &query("source.example"), Duration::from_secs(1)).unwrap();
        assert!(matches!(
            &response.answers[0].rdata,
            RData::A(ip) if *ip == Ipv4Addr::new(203, 0, 113, 67)
        ));
        worker.join().unwrap();
    }

    #[test]
    /// The last of four SAD DNS defenses. No answer means the port may have been observed;
    /// returning the socket to the pool would send the next query from the same port and extend the
    /// observation window. Socket reuse looks like a harmless saving of a bind call, so this pins
    /// it.
    fn unanswered_exchange_never_parks_its_socket_for_reuse() {
        let responder = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = responder.local_addr().unwrap();
        let bind = outgoing_bind(server);
        let idle_now =
            || UDP_SOCKET_POOL.with(|pool| pool.borrow().get(&bind).map_or(0, |e| e.idle.len()));

        let dead = {
            let closed = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = closed.local_addr().unwrap();
            drop(closed);
            addr
        };
        let request = query("unanswered.example");
        let wire = request.try_encode().unwrap();

        let before = idle_now();
        for _ in 0..UDP_SOCKET_POOL_SIZE * 2 {
            let result = udp_exchange(
                dead,
                &wire,
                request.header.id,
                &request,
                Duration::from_millis(50),
                false,
            );
            assert!(result.is_err(), "죽은 업스트림에서 답이 오면 안 된다");
        }
        assert_eq!(
            idle_now(),
            before,
            "답을 못 받은 소켓이 풀에 들어갔습니다. 다음 질의가 관측된 포트로 나갑니다"
        );

        let worker = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let (n, client) = responder.recv_from(&mut buf).unwrap();
            let parsed = Message::parse(&buf[..n]).unwrap();
            responder
                .send_to(
                    &answer_for(&parsed, Ipv4Addr::new(203, 0, 113, 9))
                        .try_encode()
                        .unwrap(),
                    client,
                )
                .unwrap();
            std::thread::sleep(Duration::from_millis(50));
        });
        udp_exchange(
            server,
            &wire,
            request.header.id,
            &request,
            Duration::from_secs(1),
            false,
        )
        .expect("살아 있는 업스트림에는 답이 온다");
        worker.join().unwrap();
        assert!(
            idle_now() > before,
            "성공한 교환마저 풀에 안 들어가면 위 단언이 아무것도 지키지 않는다"
        );
    }

    /// Fake upstream answering over UDP and TCP on one port. A port free for TCP may still fail for
    /// UDP: on Windows, ranges reserved by Hyper-V give permission denied, and those ranges differ
    /// per protocol. Ephemeral ports come out in order, so the mismatched TCP sockets are held
    /// while walking past the range. `udp_reply` builds the UDP answer; TCP always gives a full
    /// answer with 9.9.9.9.
    fn spawn_udp_tcp_upstream(udp_reply: fn(&Message) -> Vec<u8>) -> SocketAddr {
        /// Enough to walk past a contiguous reserved range.
        const ATTEMPTS: usize = 512;

        let mut pair = None;
        let mut last_error = None;
        let mut taken = Vec::new();
        for _ in 0..ATTEMPTS {
            let tcp = TcpListener::bind("127.0.0.1:0").expect("TCP 바인딩");
            let addr = tcp.local_addr().expect("TCP 주소");
            match UdpSocket::bind(addr) {
                Ok(udp) => {
                    pair = Some((tcp, udp, addr));
                    break;
                }
                Err(error) => {
                    last_error = Some(error);
                    taken.push(tcp);
                }
            }
        }
        let (tcp, udp, addr) = pair.unwrap_or_else(|| {
            panic!("같은 포트 UDP/TCP 바인딩 {ATTEMPTS}회 실패: {last_error:?}")
        });
        drop(taken);

        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = udp.recv_from(&mut buf) {
                if let Ok(req) = Message::parse(&buf[..n]) {
                    let _ = udp.send_to(&udp_reply(&req), from);
                }
            }
        });
        std::thread::spawn(move || {
            for stream in tcp.incoming() {
                let mut s = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let mut lenb = [0u8; 2];
                if s.read_exact(&mut lenb).is_err() {
                    continue;
                }
                let len = u16::from_be_bytes(lenb) as usize;
                let mut mbuf = vec![0u8; len];
                if s.read_exact(&mut mbuf).is_err() {
                    continue;
                }
                let req = Message::parse(&mbuf).unwrap();
                let out = answer_for(&req, Ipv4Addr::new(9, 9, 9, 9))
                    .try_encode()
                    .unwrap();
                let _ = s.write_all(&(out.len() as u16).to_be_bytes());
                let _ = s.write_all(&out);
            }
        });
        addr
    }

    /// Checks the full TCP answer comes back and returns the time taken.
    fn resolve_through_tcp_fallback(addr: SocketAddr) -> Duration {
        let fwd = Forwarder::new(vec![addr], Duration::from_secs(20));
        let started = Instant::now();
        let resp = fwd.resolve(&query("trunc.example.com")).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(resp.answers.len(), 1, "TCP 폴백으로 전체 응답");
        match &resp.answers[0].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(9, 9, 9, 9)),
            _ => panic!("A 기대"),
        }
        elapsed
    }

    #[test]
    fn tcp_fallback_on_truncation() {
        let addr = spawn_udp_tcp_upstream(|req| {
            let mut tc = Message::default();
            tc.header.id = req.header.id;
            tc.header.response = true;
            tc.header.truncated = true;
            tc.questions = req.questions.clone();
            tc.try_encode().unwrap()
        });
        resolve_through_tcp_fallback(addr);
    }

    #[test]
    /// A proxy intercepting UDP 53 cuts answers this way at 512 bytes; dropping and waiting would
    /// spend the whole query timeout and fail.
    fn tcp_fallback_on_reply_cut_without_tc() {
        let addr = spawn_udp_tcp_upstream(|req| {
            let full = answer_for(req, Ipv4Addr::new(9, 9, 9, 9))
                .try_encode()
                .unwrap();
            full[..full.len() - 3].to_vec()
        });
        let elapsed = resolve_through_tcp_fallback(addr);
        assert!(
            elapsed < Duration::from_secs(5),
            "잘린 응답을 버리고 제한 시간까지 기다렸다: {elapsed:?}"
        );
    }

    #[test]
    fn a_larger_client_udp_size_is_not_passed_upstream() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let (sizes, seen) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                if let Ok(req) = Message::parse(&buf[..n]) {
                    let _ = sizes.send(req.opt().map(|opt| opt.class.0));
                    let answer = answer_for(&req, Ipv4Addr::new(1, 2, 3, 4));
                    let _ = sock.send_to(&answer.try_encode().unwrap(), from);
                }
            }
        });
        let fwd = Forwarder::new(vec![addr], Duration::from_secs(2));
        for (client, upstream) in [(4096, 1232), (1232, 1232), (512, 512)] {
            let mut request = query("size.example.com");
            let edns = onetdns_proto::Edns {
                udp_payload: client,
                ..Default::default()
            };
            request.additionals.push(edns.try_to_record().unwrap());
            fwd.resolve(&request).unwrap();
            let sent = seen.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(sent, Some(upstream), "client {client}");
        }
    }

    #[test]
    fn fails_over_to_second_upstream() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead = blackhole.local_addr().unwrap();

        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while blackhole.recv_from(&mut buf).is_ok() {}
        });
        let alive = mock_udp(Ipv4Addr::new(1, 1, 1, 1));

        let fwd = Forwarder::new(vec![dead, alive], Duration::from_millis(300));
        let resp = fwd.resolve(&query("failover.example.com")).unwrap();
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 1, 1, 1)),
            _ => panic!("A 기대"),
        }
    }

    #[test]
    fn fails_over_on_servfail_rcode() {
        let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
        let healthy = mock_udp(Ipv4Addr::new(4, 3, 2, 1));
        let fwd = Forwarder::new(vec![failing, healthy], Duration::from_secs(2));

        let response = fwd.resolve(&query("rcode-failover.example.com")).unwrap();
        assert_eq!(response.header.rcode, ResponseCode::NoError.0);
        match response.answers.first().map(|r| &r.rdata) {
            Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(4, 3, 2, 1)),
            other => panic!("두 번째 업스트림의 A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    }

    #[test]
    fn query_statistics_penalizes_parseable_servfail() {
        let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
        let healthy = mock_udp(Ipv4Addr::new(203, 0, 113, 8));
        let forwarder = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
            .with_strategy(Strategy::QueryStatistics);

        let response = forwarder
            .resolve(&query("statistics-failover.example.com"))
            .unwrap();
        assert_eq!(response.header.rcode, ResponseCode::NoError.0);
        let (failing_stat, healthy_stat) = (&forwarder.stats[0], &forwarder.stats[1]);
        assert_eq!(
            failing_stat.failures.load(Ordering::Relaxed),
            1,
            "SERVFAIL은 성공으로 집계하면 안 됨"
        );
        assert_eq!(healthy_stat.failures.load(Ordering::Relaxed), 0);
        assert!(healthy_stat.samples.load(Ordering::Relaxed) >= 1);
    }

    #[test]
    fn fails_over_on_empty_noerror() {
        let lame = mock_udp_empty(ResponseCode::NoError.0, Duration::ZERO);
        let healthy = mock_udp(Ipv4Addr::new(6, 5, 4, 3));
        let fwd = Forwarder::new(vec![lame, healthy], Duration::from_secs(2));

        let response = fwd.resolve(&query("lame-failover.example.com")).unwrap();
        assert_eq!(response.header.rcode, ResponseCode::NoError.0);
        match response.answers.first().map(|r| &r.rdata) {
            Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(6, 5, 4, 3)),
            other => panic!("두 번째 업스트림의 A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    }

    #[test]
    fn fails_over_on_cname_only() {
        let partial = mock_udp_cname_only();
        let healthy = mock_udp(Ipv4Addr::new(9, 8, 7, 6));
        let fwd = Forwarder::new(vec![partial, healthy], Duration::from_secs(2));

        let response = fwd.resolve(&query("alias.example.com")).unwrap();
        assert!(response
            .answers
            .iter()
            .any(|record| record.rdata == RData::A(Ipv4Addr::new(9, 8, 7, 6))));
    }

    #[test]
    fn all_upstreams_servfail_returns_servfail() {
        let a = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
        let b = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
        let fwd = Forwarder::new(vec![a, b], Duration::from_secs(2));

        let response = fwd.resolve(&query("allfail.example.com")).unwrap();
        assert_eq!(response.header.rcode, ResponseCode::ServFail.0);
    }

    #[test]
    fn unproven_nxdomain_fails_over() {
        let nx = mock_udp_empty(ResponseCode::NXDomain.0, Duration::ZERO);
        let healthy = mock_udp(Ipv4Addr::new(1, 2, 3, 4));
        let fwd = Forwarder::new(vec![nx, healthy], Duration::from_secs(2));

        let response = fwd.resolve(&query("nope.example.com")).unwrap();
        assert_eq!(response.header.rcode, ResponseCode::NoError.0);
        assert!(response
            .answers
            .iter()
            .any(|record| record.rdata == RData::A(Ipv4Addr::new(1, 2, 3, 4))));
    }

    #[test]
    fn final_response_requires_relevant_class_and_negative_soa() {
        let request = query("host.example");
        let question = request.questions[0].clone();
        let mut response = Message::default();
        response.header.response = true;
        response.questions = request.questions.clone();

        let mut wrong_class = Record::new(
            question.name.clone(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        );
        wrong_class.class = onetdns_proto::DnsClass(3);
        response.answers.push(wrong_class);
        assert_eq!(response_class(&request, &response), RespClass::Incomplete);

        response.answers.clear();
        response.header.rcode = ResponseCode::NXDomain.0;
        assert_eq!(response_class(&request, &response), RespClass::Incomplete);

        response.authorities.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            60,
            RData::soa(onetdns_proto::Soa {
                mname: Name::from_str("ns.attacker.invalid").unwrap(),
                rname: Name::from_str("hostmaster.attacker.invalid").unwrap(),
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 3600,
                minimum: 60,
            }),
        ));
        assert_eq!(response_class(&request, &response), RespClass::Incomplete);

        response.authorities.clear();
        response.authorities.push(Record::new(
            Name::from_str("example").unwrap(),
            60,
            RData::soa(onetdns_proto::Soa {
                mname: Name::from_str("ns.example").unwrap(),
                rname: Name::from_str("hostmaster.example").unwrap(),
                serial: 1,
                refresh: 60,
                retry: 60,
                expire: 3600,
                minimum: 60,
            }),
        ));
        assert_eq!(response_class(&request, &response), RespClass::Final);

        response.answers.push(Record::new(
            question.name,
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        ));
        assert_eq!(response_class(&request, &response), RespClass::Incomplete);
    }

    #[test]
    fn yxdomain_is_final_not_retryable() {
        let request = Message::query(1, Name::from_str("host.example").unwrap(), RecordType::A);
        let mut response = request.clone();
        response.header.response = true;
        response.header.rcode = ResponseCode::YXDomain.0;
        assert_eq!(response_class(&request, &response), RespClass::Final);
    }

    #[test]
    fn final_response_rejects_unrelated_any_and_conflicting_cname_data() {
        let mut any_request =
            Message::query(1, Name::from_str("host.example").unwrap(), RecordType::ANY);
        let mut response = any_request.clone();
        response.header.response = true;
        response.answers.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ));
        assert_eq!(
            response_class(&any_request, &response),
            RespClass::Incomplete
        );

        response.answers.clear();
        response.answers.push(Record::new(
            any_request.questions[0].name.clone(),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 2)),
        ));
        assert_eq!(response_class(&any_request, &response), RespClass::Final);

        any_request.questions[0].qtype = RecordType::A;
        response.questions = any_request.questions.clone();
        response.answers.push(Record::new(
            any_request.questions[0].name.clone(),
            300,
            RData::Cname(Name::from_str("target.example").unwrap()),
        ));
        assert_eq!(
            response_class(&any_request, &response),
            RespClass::Incomplete
        );
    }

    #[test]
    fn no_upstream_errors() {
        let fwd = Forwarder::new(vec![], Duration::from_secs(1));
        assert!(matches!(
            fwd.resolve(&query("x.com")),
            Err(ForwardError::NoUpstream)
        ));
    }

    fn mock_udp_slow(ip: Ipv4Addr, delay: Duration) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                if let Ok(req) = Message::parse(&buf[..n]) {
                    std::thread::sleep(delay);
                    let _ = sock.send_to(&answer_for(&req, ip).try_encode().unwrap(), from);
                }
            }
        });
        addr
    }

    #[test]
    fn every_strategy_notes_the_upstream_that_answered() {
        let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
        let healthy = mock_udp(Ipv4Addr::new(4, 4, 4, 4));
        for strategy in [
            Strategy::Sequential,
            Strategy::RoundRobin,
            Strategy::QueryStatistics,
            Strategy::Parallel,
        ] {
            let fwd = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
                .with_strategy(strategy);
            clear_response_source();
            fwd.resolve(&query("source.example.com")).unwrap();
            match take_response_source() {
                Some(ResponseSource::Label(label)) => {
                    assert_eq!(&*label, healthy.to_string(), "{strategy:?}")
                }
                _ => panic!("{strategy:?}: 응답한 업스트림이 기록되지 않았다"),
            }
        }
    }

    #[test]
    fn noting_a_label_reuses_the_thread_buffer() {
        note_response_source("tls://dns.example");
        let first = take_response_source();
        let Some(ResponseSource::Label(label)) = &first else {
            panic!("레이블이 기록되지 않았다");
        };
        let buffer = label.as_ptr();
        drop(first);
        note_response_source("udp");
        let Some(ResponseSource::Label(label)) = take_response_source() else {
            panic!("레이블이 기록되지 않았다");
        };
        assert_eq!(&*label, "udp");
        assert_eq!(
            label.as_ptr(),
            buffer,
            "두 번째 기록이 버퍼를 새로 할당했다"
        );
    }

    #[test]
    fn parallel_picks_fastest() {
        let slow = mock_udp_slow(Ipv4Addr::new(2, 2, 2, 2), Duration::from_millis(600));
        let fast = mock_udp(Ipv4Addr::new(1, 1, 1, 1));
        let fwd = Forwarder::new(vec![slow, fast], Duration::from_secs(3))
            .with_strategy(Strategy::Parallel);

        let t0 = std::time::Instant::now();
        let resp = fwd.resolve(&query("race.example.com")).unwrap();
        let elapsed = t0.elapsed();
        match &resp.answers[0].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(1, 1, 1, 1), "빠른 업스트림 응답"),
            _ => panic!("A 기대"),
        }

        assert!(
            elapsed < Duration::from_millis(400),
            "느린 업스트림 대기 안 함: {elapsed:?}"
        );
    }

    #[test]
    /// Looking only at speed, the error would win.
    fn parallel_prefers_final_over_fast_servfail() {
        let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
        let healthy = mock_udp_slow(Ipv4Addr::new(3, 3, 3, 3), Duration::from_millis(80));
        let fwd = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
            .with_strategy(Strategy::Parallel);

        let response = fwd.resolve(&query("parallel-rcode.example.com")).unwrap();
        assert_eq!(response.header.rcode, ResponseCode::NoError.0);
        match response.answers.first().map(|r| &r.rdata) {
            Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(3, 3, 3, 3)),
            other => panic!("정상 A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
        }
    }

    #[test]
    fn parallel_limit_is_concurrency_not_upstream_selection() {
        let failing = mock_udp_empty(ResponseCode::ServFail.0, Duration::ZERO);
        let healthy = mock_udp(Ipv4Addr::new(8, 8, 4, 4));
        let forwarder = Forwarder::new(vec![failing, healthy], Duration::from_secs(2))
            .with_strategy(Strategy::Parallel)
            .with_parallel_limit(1);

        let response = forwarder
            .resolve(&query("parallel-limit.example.com"))
            .unwrap();
        assert_eq!(response.header.rcode, ResponseCode::NoError.0);
        match response.answers.first().map(|record| &record.rdata) {
            Some(RData::A(ip)) => assert_eq!(*ip, Ipv4Addr::new(8, 8, 4, 4)),
            other => {
                panic!("두 번째 업스트림의 정상 A 레코드를 예상했지만 실제 값은 {other:?}입니다")
            }
        }
    }

    #[test]
    fn parallel_survives_dead_upstream() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead = blackhole.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while blackhole.recv_from(&mut buf).is_ok() {}
        });
        let alive = mock_udp(Ipv4Addr::new(7, 7, 7, 7));

        let fwd = Forwarder::new(vec![dead, alive], Duration::from_secs(5))
            .with_strategy(Strategy::Parallel);
        let t0 = std::time::Instant::now();
        let resp = fwd.resolve(&query("survive.example.com")).unwrap();
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(7, 7, 7, 7)),
            _ => panic!("A 기대"),
        }

        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "죽은 업스트림 대기 안 함"
        );
    }

    #[test]
    fn e2e_runtime_plus_forwarder() {
        use onetdns_runtime::{Handler, RequestCtx, Server, ServerConfig};

        let up = mock_udp(Ipv4Addr::new(2, 2, 2, 2));

        struct FwdHandler {
            fwd: Forwarder,
        }
        impl Handler for FwdHandler {
            fn handle(&self, request: &Message, _ctx: &RequestCtx) -> Option<Message> {
                self.fwd.resolve(request).ok()
            }
        }

        let handler = Arc::new(FwdHandler {
            fwd: Forwarder::new(vec![up], Duration::from_secs(2)),
        });
        let cfg = ServerConfig {
            pin_cores: false,
            tcp: false,
            poll_interval: Duration::from_millis(100),
            ..Default::default()
        };
        let server = Server::bind(([127, 0, 0, 1], 0).into(), handler, cfg).unwrap();
        let addr = server.udp_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client
            .send_to(&query("e2e.example.com").try_encode().unwrap(), addr)
            .unwrap();
        let mut buf = [0u8; 4096];
        let (n, _) = client.recv_from(&mut buf).unwrap();
        let resp = Message::parse(&buf[..n]).unwrap();

        assert_eq!(resp.header.id, 0xBEEF);
        assert_eq!(resp.answers.len(), 1);
        match &resp.answers[0].rdata {
            RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(2, 2, 2, 2)),
            _ => panic!("A 기대"),
        }
        server.shutdown();
    }

    fn run_authority_query(query: &mut AuthorityQuery) -> Result<Message, ForwardError> {
        loop {
            if let Some(result) = query.poll() {
                return result;
            }
            wait_any(std::iter::once(&*query), query.deadline());
        }
    }

    /// Answers every query after `delay`, counting them; `skip` queries are dropped unanswered
    /// first.
    fn counting_udp(delay: Duration, skip: usize) -> (SocketAddr, Arc<AtomicUsize>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                let Ok(req) = Message::parse(&buf[..n]) else {
                    continue;
                };
                if seen.fetch_add(1, Ordering::SeqCst) < skip {
                    continue;
                }
                std::thread::sleep(delay);
                let answer = answer_for(&req, Ipv4Addr::new(192, 0, 2, 20));
                let _ = sock.send_to(&answer.try_encode().unwrap(), from);
            }
        });
        (addr, count)
    }

    #[test]
    fn an_authority_query_runs_on_the_calling_thread_and_keeps_its_socket() {
        let server = mock_udp(Ipv4Addr::new(192, 0, 2, 10));
        let request = Arc::new(query("inline.example"));
        let mut asked = AuthorityQuery::start(
            server,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Udp,
            false,
        );
        let answer = run_authority_query(&mut asked).expect("답을 받아야 합니다");
        assert_eq!(answer.header.id, request.header.id);
        assert!(matches!(
            answer.answers.first().map(|r| &r.rdata),
            Some(RData::A(ip)) if *ip == Ipv4Addr::new(192, 0, 2, 10)
        ));
        let idle = UDP_SOCKET_POOL.with(|pool| {
            pool.borrow()
                .get(&outgoing_bind(server))
                .map_or(0, |entry| entry.idle.len())
        });
        assert_eq!(
            idle, 1,
            "교환에 쓴 소켓이 이 스레드의 풀로 돌아오지 않았습니다"
        );
    }

    #[test]
    fn a_dropped_authority_query_does_not_hold_up_the_next_one() {
        let (server, count) = counting_udp(Duration::ZERO, 1);
        let request = Arc::new(query("cancel.example"));
        let first = AuthorityQuery::start(
            server,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Udp,
            false,
        );
        assert!(wait_until(Duration::from_secs(5), || count
            .load(Ordering::SeqCst)
            == 1));
        drop(first);

        // From another thread: a thread never joins an exchange it leads itself.
        let started = Instant::now();
        let answer = std::thread::spawn(move || {
            query_server_over(
                server,
                &request,
                Duration::from_secs(5),
                AuthorityTransport::Udp,
                false,
            )
        })
        .join()
        .unwrap();
        assert!(answer.is_ok(), "{answer:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "버린 교환에 합류해 그 교환의 시간 초과를 기다렸습니다"
        );
    }

    #[test]
    fn a_query_another_thread_already_sent_is_joined_and_wakes_the_waiter() {
        let (server, count) = counting_udp(Duration::from_millis(300), 0);
        let request = Arc::new(query("join.example"));
        let leader = {
            let request = request.clone();
            std::thread::spawn(move || {
                query_server_over(
                    server,
                    &request,
                    Duration::from_secs(5),
                    AuthorityTransport::Udp,
                    false,
                )
            })
        };
        assert!(wait_until(Duration::from_secs(5), || count
            .load(Ordering::SeqCst)
            == 1));

        let started = Instant::now();
        let mut follower = AuthorityQuery::start(
            server,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Udp,
            false,
        );
        let answer = run_authority_query(&mut follower).expect("앞선 교환의 답을 받아야 합니다");
        assert_eq!(answer.header.id, request.header.id);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "앞선 교환이 끝났는데 깨어나지 못했습니다"
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "같은 질의를 한 번 더 보냈습니다"
        );
        assert!(leader.join().unwrap().is_ok());
    }

    #[test]
    fn a_dropped_query_others_joined_is_finished_for_them() {
        let (server, count) = counting_udp(Duration::from_millis(300), 0);
        let request = Arc::new(query("handoff.example"));
        let leader = AuthorityQuery::start(
            server,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Udp,
            false,
        );
        assert!(wait_until(Duration::from_secs(5), || count
            .load(Ordering::SeqCst)
            == 1));
        let follower = {
            let request = request.clone();
            std::thread::spawn(move || {
                query_server_over(
                    server,
                    &request,
                    Duration::from_secs(5),
                    AuthorityTransport::Udp,
                    false,
                )
            })
        };
        assert!(wait_until(Duration::from_secs(5), || {
            authority_flights().each().any(|shard| {
                shard.map.iter().any(|(key, flight)| {
                    key.key().server == server && flight.waiters.load(Ordering::SeqCst) > 0
                })
            })
        }));
        drop(leader);

        let answer = follower.join().unwrap();
        assert!(
            answer.is_ok(),
            "합류한 쪽이 답을 받지 못했습니다: {answer:?}"
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "같은 질의를 한 번 더 보냈습니다"
        );
    }

    #[test]
    /// The fourth SAD DNS layer on the path recursion takes; see `udp_exchange`'s test.
    fn an_unanswered_or_dropped_authority_query_never_parks_its_socket() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = silent.local_addr().unwrap();
        let bind = outgoing_bind(server);
        let pooled = || {
            UDP_SOCKET_POOL.with(|pool| {
                pool.borrow()
                    .get(&bind)
                    .map_or((0, 0), |e| (e.idle.len(), e.owned))
            })
        };
        let request = Arc::new(query("unanswered.example"));
        for _ in 0..UDP_SOCKET_POOL_SIZE * 2 {
            let mut asked = AuthorityQuery::start(
                server,
                &request,
                Duration::from_millis(20),
                AuthorityTransport::Udp,
                false,
            );
            assert!(run_authority_query(&mut asked).is_err());
            drop(AuthorityQuery::start(
                server,
                &request,
                Duration::from_secs(5),
                AuthorityTransport::Udp,
                false,
            ));
        }
        assert_eq!(
            pooled(),
            (0, 0),
            "답을 못 받은 소켓이 풀에 들어갔습니다. 다음 질의가 관측된 포트로 나갑니다"
        );
        drop(silent);
    }

    #[test]
    fn a_truncated_authority_answer_is_asked_again_over_tcp() {
        let addr = spawn_udp_tcp_upstream(|req| {
            let mut tc = Message::default();
            tc.header.id = req.header.id;
            tc.header.response = true;
            tc.header.truncated = true;
            tc.questions = req.questions.clone();
            tc.try_encode().unwrap()
        });
        let request = Arc::new(query("trunc.example.com"));
        let mut asked = AuthorityQuery::start(
            addr,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Udp,
            false,
        );
        let answer = run_authority_query(&mut asked).expect("TCP로 다시 물어 답을 받아야 합니다");
        assert!(matches!(
            answer.answers.first().map(|r| &r.rdata),
            Some(RData::A(ip)) if *ip == Ipv4Addr::new(9, 9, 9, 9)
        ));
    }

    /// Answers every query over TCP after `delay`, counting them.
    fn counting_tcp(delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().map_while(Result::ok) {
                let seen = seen.clone();
                std::thread::spawn(move || loop {
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).is_err() {
                        return;
                    }
                    let mut wire = vec![0; usize::from(u16::from_be_bytes(len))];
                    if stream.read_exact(&mut wire).is_err() {
                        return;
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(delay);
                    let request = Message::parse(&wire).unwrap();
                    let answer = answer_for(&request, Ipv4Addr::new(192, 0, 2, 30));
                    let answer = answer.try_encode().unwrap();
                    let mut framed = (answer.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&answer);
                    if stream.write_all(&framed).is_err() {
                        return;
                    }
                });
            }
        });
        (addr, count)
    }

    #[test]
    fn a_tcp_authority_query_moves_only_when_polled_and_keeps_its_connection() {
        let (server, count) = counting_tcp(Duration::ZERO);
        let request = Arc::new(query("tcp-here.example"));
        let mut asked = AuthorityQuery::start(
            server,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Tcp,
            false,
        );
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            count.load(Ordering::SeqCst),
            0,
            "부르지 않았는데 질의가 나갔습니다. 다른 스레드가 교환을 돌립니다"
        );
        let answer = run_authority_query(&mut asked).expect("TCP로 답을 받아야 합니다");
        assert!(matches!(
            answer.answers.first().map(|r| &r.rdata),
            Some(RData::A(ip)) if *ip == Ipv4Addr::new(192, 0, 2, 30)
        ));

        let (server, accepted) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
        for name in ["kept-1.example", "kept-2.example"] {
            let mut asked = AuthorityQuery::start(
                server,
                &Arc::new(query(name)),
                Duration::from_secs(5),
                AuthorityTransport::Tcp,
                false,
            );
            run_authority_query(&mut asked).expect("TCP로 답을 받아야 합니다");
        }
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "답을 다 읽은 연결을 다음 질의에 쓰지 않았습니다"
        );
    }

    #[test]
    fn a_tcp_authority_query_leaves_a_silent_kept_connection_before_its_deadline() {
        let (server, accepted) = spawn_tcp_answerer(AfterAnswer::Ignore);
        let request = Arc::new(query("silent-kept.example"));
        let ask = || {
            let mut asked = AuthorityQuery::start(
                server,
                &request,
                Duration::from_secs(3),
                AuthorityTransport::Tcp,
                false,
            );
            run_authority_query(&mut asked)
        };
        ask().expect("첫 질의");
        let started = Instant::now();
        ask().expect("답하지 않는 연결을 버리고 새 연결로 물어야 합니다");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "이어 둔 연결의 첫 시도 기한에 깨어나지 않고 질의 기한까지 기다렸습니다"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_dropped_tcp_query_others_joined_is_finished_for_them() {
        let (server, count) = counting_tcp(Duration::from_millis(300));
        let request = Arc::new(query("tcp-handoff.example"));
        let mut leader = AuthorityQuery::start(
            server,
            &request,
            Duration::from_secs(5),
            AuthorityTransport::Tcp,
            false,
        );
        let until = Instant::now() + Duration::from_secs(5);
        while count.load(Ordering::SeqCst) == 0 {
            assert!(leader.poll().is_none(), "답이 너무 일찍 왔습니다");
            assert!(Instant::now() < until, "질의가 나가지 않았습니다");
            std::thread::sleep(Duration::from_millis(1));
        }
        let follower = {
            let request = request.clone();
            std::thread::spawn(move || {
                query_server_over(
                    server,
                    &request,
                    Duration::from_secs(5),
                    AuthorityTransport::Tcp,
                    false,
                )
            })
        };
        assert!(wait_until(Duration::from_secs(5), || {
            authority_flights().each().any(|shard| {
                shard.map.iter().any(|(key, flight)| {
                    key.key().server == server && flight.waiters.load(Ordering::SeqCst) > 0
                })
            })
        }));
        drop(leader);

        let answer = follower.join().unwrap();
        assert!(
            answer.is_ok(),
            "합류한 쪽이 답을 받지 못했습니다: {answer:?}"
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "같은 질의를 한 번 더 보냈습니다"
        );
    }
}
