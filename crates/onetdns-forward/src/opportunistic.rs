//! Opportunistic encryption to authoritative servers (RFC 9539). A server is asked over DoT or DoQ
//! only after a probe got an answer that way; until then, and whenever encryption fails, it is asked
//! in plaintext. The certificate is not checked, so this hides queries from passive observers but
//! not from an attacker on the path.

use std::collections::hash_map::RandomState;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::{BoundedMap, Sharded};
use onetdns_proto::Message;
use onetdns_tls::{
    client_handshake, ClientConfig, InsecureVerifier, KeyExchangePolicy, TlsSession,
};

use crate::authority::{server_table_bytes, AuthorityTransport};
use crate::doq::{self, DoqConn};
use crate::dot::{self, DotConn};
use crate::idle::SharedIdle;
use crate::ForwardError;

/// How long an answer over encryption keeps a server on the encrypted path (RFC 9539 default).
const PERSISTENCE: Duration = Duration::from_secs(3 * 24 * 60 * 60);

/// How long a failure keeps a server off it (RFC 9539 default).
const DAMPING: Duration = Duration::from_secs(24 * 60 * 60);

/// The RFC 9539 default. A query's own exchange usually has less; a timeout there only drops a
/// success, so a probe with this timeout decides.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Each probe is a thread holding a socket for up to `PROBE_TIMEOUT` per encryption it tries.
const MAX_PROBES: usize = 16;

/// Each new connection uses one, and the pool keeps this many connections to a server.
const TICKETS_PER_SERVER: usize = crate::idle::IDLE_PER_SERVER;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encryption {
    Dot,
    Doq,
}

impl Encryption {
    /// Tried in this order. DoQ comes first because a resumed DoQ connection carries the query in
    /// its first flight, so asking a server that closed the idle connection costs no extra round
    /// trip.
    const ALL: [Encryption; 2] = [Encryption::Doq, Encryption::Dot];

    /// TCP, TLS 1.3, and the query for DoT; the QUIC handshake and the query for DoQ without a
    /// ticket.
    pub fn round_trips_on_new_connection(self) -> u32 {
        match self {
            Encryption::Dot => 3,
            Encryption::Doq => 2,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Encryption::Dot => "dot",
            Encryption::Doq => "doq",
        }
    }

    fn alpn(self) -> &'static [u8] {
        match self {
            Encryption::Dot => b"dot",
            Encryption::Doq => b"doq",
        }
    }
}

/// Where to ask a server over encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedRoute {
    pub endpoint: SocketAddr,
    pub encryption: Encryption,
}

impl EncryptedRoute {
    pub fn transport(self) -> AuthorityTransport {
        AuthorityTransport::Encrypted(self.encryption)
    }
}

/// What the process remembers about servers is shared by every holder, so it survives a rebuild on
/// reload; the ports only say where the encrypted endpoints are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpportunisticEncryption {
    dot_port: u16,
    doq_port: u16,
}

impl Default for OpportunisticEncryption {
    fn default() -> Self {
        Self::with_ports(853, 853)
    }
}

impl OpportunisticEncryption {
    /// Ports other than 853 only for tests.
    pub fn with_ports(dot_port: u16, doq_port: u16) -> Self {
        Self { dot_port, doq_port }
    }

    fn keys(self, server: IpAddr) -> [Key; 2] {
        Encryption::ALL.map(|encryption| {
            let port = match encryption {
                Encryption::Dot => self.dot_port,
                Encryption::Doq => self.doq_port,
            };
            (SocketAddr::new(server, port), encryption)
        })
    }

    /// Some while the server's last answer over DoT or DoQ is recent.
    pub fn route(self, server: IpAddr) -> Option<EncryptedRoute> {
        let memory = memory();
        let hash = memory.hash(&server);
        memory
            .lock_hashed(hash)
            .route(hash, self.keys(server), Instant::now())
            .map(|(endpoint, encryption)| EncryptedRoute {
                endpoint,
                encryption,
            })
    }

    /// Asks `server` the same request in the background over each encryption not known to fail,
    /// in order, until one answers, and returns at once. Does nothing while a route is known, a
    /// probe runs, or both failed within `DAMPING`.
    pub fn probe(self, server: IpAddr, request: &Message) {
        let Some(slot) = ProbeSlot::claim(self.keys(server), &PROBES) else {
            return;
        };
        let request = request.clone();
        let _ = std::thread::Builder::new()
            .name("adot-probe".into())
            .spawn(move || slot.probe(&request));
    }

    /// Records that a query over `route` went unanswered past the time the resolver waits for it.
    /// Like a timeout shorter than a probe's, this drops a success but not a failure: the server
    /// is asked in plaintext until a probe gets an answer again.
    pub fn outlasted(self, route: EncryptedRoute) {
        memory_of(route.endpoint.ip()).record(
            (route.endpoint, route.encryption),
            Outcome::CutShort,
            Instant::now(),
        );
    }
}

/// Servers whose last answer over encryption is recent, each with the protocol queries to it use.
pub fn encrypted_servers() -> Vec<(IpAddr, Encryption)> {
    let now = Instant::now();
    let mut servers = Vec::new();
    for shard in memory().each() {
        servers.extend(
            shard
                .status
                .iter()
                .filter(|(_, status)| status.state(now) == State::Encrypted)
                .map(|(&ByServer((endpoint, encryption)), _)| (endpoint.ip(), encryption)),
        );
    }
    servers.sort_unstable_by_key(|&(server, encryption)| {
        let order = Encryption::ALL
            .iter()
            .position(|&tried| tried == encryption);
        (server, order)
    });
    servers.dedup_by_key(|(server, _)| *server);
    servers
}

type Key = (SocketAddr, Encryption);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Probing,

    /// When it last answered over encryption.
    Answered(Instant),

    Failed(Instant),
}

/// What a status decides now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Answered within `PERSISTENCE`: queries go this way.
    Encrypted,
    Probing,
    /// Failed within `DAMPING`: not tried again until then.
    Failed,
    Expired,
}

impl Status {
    fn state(self, now: Instant) -> State {
        match self {
            Status::Probing => State::Probing,
            Status::Answered(at) if now.saturating_duration_since(at) < PERSISTENCE => {
                State::Encrypted
            }
            Status::Failed(at) if now.saturating_duration_since(at) < DAMPING => State::Failed,
            Status::Answered(_) | Status::Failed(_) => State::Expired,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Answered,
    Failed,

    /// Timed out sooner than a probe would have; says nothing about the server.
    CutShort,
}

/// Hashes as its server's IP, so the hash that picks a server's shard also finds both of its
/// endpoints there.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ByServer(Key);

impl Hash for ByServer {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0 .0.ip().hash(state);
    }
}

/// Per encrypted endpoint, the RFC 9539 state reduced to what changes a decision. A `hash`
/// argument is the hash of the server's IP by the hasher the memory was built with.
struct Memory {
    status: BoundedMap<ByServer, Status>,
}

impl Memory {
    fn with_hasher(capacity: usize, hasher: &RandomState) -> Self {
        Self {
            status: BoundedMap::with_hasher(capacity, hasher.clone()),
        }
    }

    fn route(&mut self, hash: u64, keys: [Key; 2], now: Instant) -> Option<Key> {
        keys.into_iter().find(|&key| {
            self.status
                .get_hashed(hash, &ByServer(key))
                .is_some_and(|status| status.state(now) == State::Encrypted)
        })
    }

    /// The endpoint to probe now, marked as probing. None while one answers, one is being probed,
    /// or all failed within `DAMPING`.
    fn claim_probe(&mut self, hash: u64, keys: [Key; 2], now: Instant) -> Option<Key> {
        if self.route(hash, keys, now).is_some() {
            return None;
        }
        for key in keys {
            let status = self.status.get_hashed(hash, &ByServer(key));
            match status.map(|status| status.state(now)) {
                Some(State::Probing) => return None,
                Some(State::Failed) => {}
                _ => {
                    self.status.put(ByServer(key), Status::Probing);
                    return Some(key);
                }
            }
        }
        None
    }

    /// A short timeout drops a success but never erases a failure or a running probe.
    fn record(&mut self, key: Key, outcome: Outcome, now: Instant) {
        match outcome {
            Outcome::Answered => self.status.put(ByServer(key), Status::Answered(now)),
            Outcome::Failed => self.status.put(ByServer(key), Status::Failed(now)),
            Outcome::CutShort => {
                if matches!(self.status.peek(&ByServer(key)), Some(Status::Answered(_))) {
                    self.status.pop(&ByServer(key));
                }
            }
        }
    }

    /// For a probe that ended without recording anything.
    fn release(&mut self, key: Key) {
        if self.status.peek(&ByServer(key)) == Some(&Status::Probing) {
            self.status.pop(&ByServer(key));
        }
    }
}

/// Split by server, so resolver threads asking different servers rarely take the same lock.
fn memory() -> &'static Sharded<Memory> {
    static MEMORY: OnceLock<Sharded<Memory>> = OnceLock::new();
    MEMORY.get_or_init(|| {
        let statuses = server_table_bytes() / BoundedMap::<ByServer, Status>::ENTRY_BYTES;
        Sharded::with_hasher(statuses, Memory::with_hasher)
    })
}

/// A server's endpoints share a shard, so a decision about the server takes one lock.
fn memory_of(server: IpAddr) -> MutexGuard<'static, Memory> {
    memory().lock(&server)
}

/// Holds one of `MAX_PROBES`; dropping it, on any path, frees the slot and the probing mark.
struct ProbeSlot {
    keys: [Key; 2],
    key: Key,
    /// The server's hash in `memory`.
    hash: u64,
    probes: &'static AtomicUsize,
}

static PROBES: AtomicUsize = AtomicUsize::new(0);

impl ProbeSlot {
    /// Asks the server's shard first: after every plaintext answer each server of the zone comes
    /// here, and nearly all have a route or failed.
    fn claim(keys: [Key; 2], probes: &'static AtomicUsize) -> Option<Self> {
        let memory = memory();
        let hash = memory.hash(&keys[0].0.ip());
        let key = memory
            .lock_hashed(hash)
            .claim_probe(hash, keys, Instant::now())?;
        if !crate::reserve_within(probes, MAX_PROBES) {
            memory.lock_hashed(hash).release(key);
            return None;
        }
        Some(Self {
            keys,
            key,
            hash,
            probes,
        })
    }

    /// Each exchange records its outcome, and a failure moves on to the next encryption; the
    /// slot is held until the last ends. Without moving on, a server offering only DoT would
    /// stay in plaintext until another plaintext answer started a probe.
    fn probe(mut self, request: &Message) {
        for _ in Encryption::ALL {
            let (endpoint, encryption) = self.key;
            let _ = crate::authority::query_server_over(
                endpoint,
                request,
                PROBE_TIMEOUT,
                AuthorityTransport::Encrypted(encryption),
                true,
            );
            let next =
                memory()
                    .lock_hashed(self.hash)
                    .claim_probe(self.hash, self.keys, Instant::now());
            match next {
                Some(next) => self.key = next,
                None => return,
            }
        }
    }
}

impl Drop for ProbeSlot {
    fn drop(&mut self) {
        memory().lock_hashed(self.hash).release(self.key);
        self.probes.fetch_sub(1, Ordering::Relaxed);
    }
}

enum EncryptedConn {
    Dot(Box<DotConn>),

    /// Non-blocking; only `DoqExchange` drives it.
    Doq(Box<DoqConn>),
}

/// Keyed by bind address, endpoint, and protocol.
type PoolKey = (SocketAddr, SocketAddr, Encryption);

fn pool() -> &'static SharedIdle<PoolKey, EncryptedConn> {
    static POOL: OnceLock<SharedIdle<PoolKey, EncryptedConn>> = OnceLock::new();
    crate::idle::shared_idle_pool(&POOL, EncryptedConn::open)
}

fn take_idle(key: &PoolKey) -> Option<EncryptedConn> {
    pool().take(key)
}

/// Any certificate and no SNI: there is no name to check against. DoQ resumes with the query in
/// early data; DoT does not resume, since without early data that saves no round trip. A classical
/// key exchange is still taken: refusing it would send the query in plaintext.
fn unauthenticated_config(endpoint: SocketAddr, encryption: Encryption) -> ClientConfig {
    let resumes = encryption == Encryption::Doq;
    ClientConfig {
        server_name: endpoint.ip().to_string(),
        verify_name: false,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        alpn: vec![encryption.alpn().to_vec()],
        client_cert: None,
        session: if resumes {
            tickets().take(endpoint, onetdns_core::unix_now_ms())
        } else {
            None
        },
        enable_early_data: resumes,
        send_key_share: true,
        key_exchange: KeyExchangePolicy::PreferHybrid,
    }
}

/// Kept apart from the upstreams' tickets: resuming skips the certificate check, and these
/// handshakes checked none.
fn tickets() -> MutexGuard<'static, Tickets> {
    static TICKETS: OnceLock<Mutex<Tickets>> = OnceLock::new();
    TICKETS
        .get_or_init(|| Mutex::new(Tickets::new(server_table_bytes())))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The tickets of each server. A server picks how big its tickets are and an attacker picks the
/// servers, so each server is charged what its tickets hold.
struct Tickets(BoundedMap<SocketAddr, Vec<TlsSession>>);

impl Tickets {
    /// What a server takes in the table apart from its tickets.
    const PLACE: usize = BoundedMap::<SocketAddr, Vec<TlsSession>>::ENTRY_BYTES;

    /// No server weighs less than its place and one session, so the count never binds before the
    /// bytes do.
    fn new(bytes: usize) -> Self {
        let lightest = Self::PLACE + std::mem::size_of::<TlsSession>();
        Self(BoundedMap::weighted(
            bytes / lightest,
            bytes,
            RandomState::new(),
        ))
    }

    /// Each ticket is used once (RFC 9539), newest first.
    fn take(&mut self, endpoint: SocketAddr, now_ms: u64) -> Option<TlsSession> {
        let stack = self.0.get_mut(&endpoint)?;
        stack.retain(|ticket| ticket.is_fresh(now_ms));
        let ticket = stack.pop();
        if stack.is_empty() {
            self.0.pop(&endpoint);
        }
        ticket
    }

    fn keep(&mut self, endpoint: SocketAddr, new: TlsSession) {
        let mut stack = self
            .0
            .peek_mut(&endpoint)
            .map(std::mem::take)
            .unwrap_or_default();
        if stack.len() == TICKETS_PER_SERVER {
            stack.remove(0);
        }
        stack.push(new);
        let bytes = Self::PLACE + stack.iter().map(TlsSession::footprint).sum::<usize>();
        self.0.put_weighted(endpoint, stack, bytes);
    }
}

impl EncryptedConn {
    /// A DoQ connection the server closed is found by its first exchange.
    fn open(&self) -> bool {
        match self {
            EncryptedConn::Dot(conn) => conn.open(),
            EncryptedConn::Doq(_) => true,
        }
    }
}

fn connect_dot(endpoint: SocketAddr, deadline: Instant) -> Result<Box<DotConn>, ForwardError> {
    let cfg = unauthenticated_config(endpoint, Encryption::Dot);
    let started = Instant::now();
    let mut tcp = crate::connect::connect_upstream(endpoint, deadline).map_err(crate::io_err)?;
    let rtt = started.elapsed();
    let tls = client_handshake(&mut tcp, &cfg).map_err(|error| {
        if Instant::now() >= deadline {
            ForwardError::Timeout
        } else {
            ForwardError::Io(format!("DoT handshake failed: {error}"))
        }
    })?;
    Ok(Box::new(DotConn::new(tcp, tls, rtt)))
}

/// Starts the handshake without waiting for it.
fn connect_doq(
    bind: SocketAddr,
    endpoint: SocketAddr,
    deadline: Instant,
) -> Result<Box<DoqConn>, ForwardError> {
    if Instant::now() >= deadline {
        return Err(ForwardError::Timeout);
    }
    let cfg = unauthenticated_config(endpoint, Encryption::Doq);
    let created = Instant::now();
    let server_name = cfg.server_name.clone();
    let (sock, conn) = crate::quicdrive::open_client_connection(
        endpoint,
        bind,
        cfg,
        onetdns_quic::doq::PEER_UNI_STREAMS,
        None,
    )?;
    // No certificate is verified, so there is none to check for revocation.
    Ok(Box::new(DoqConn::new(
        sock,
        conn,
        created,
        &server_name,
        false,
    )))
}

/// Records the outcome for `route` and the next probe. A kept connection that fails is taken as
/// closed by the server, which is not a failure, and the query moves to a new one.
pub(crate) fn exchange(
    endpoint: SocketAddr,
    encryption: Encryption,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    let deadline = crate::deadline::deadline_after(timeout);
    match encryption {
        Encryption::Dot => {
            let result = ask_dot(endpoint, wire, wire_id, request, deadline);
            settle((endpoint, encryption), timeout, result.as_ref().err());
            result
        }
        Encryption::Doq => DoqExchange::start(endpoint, wire, deadline, timeout)?.run(request),
    }
}

/// `error` None for an answer. A timeout shorter than a probe's says nothing about the server.
fn settle(key: Key, timeout: Duration, error: Option<&ForwardError>) {
    let outcome = match error {
        None => Outcome::Answered,
        Some(ForwardError::Timeout) if timeout < PROBE_TIMEOUT => Outcome::CutShort,
        Some(_) => Outcome::Failed,
    };
    if outcome != Outcome::Answered {
        onetdns_core::debug!(event = "forward.opportunistic_failed",
            addr = %key.0,
            encryption = ?key.1,
            reason = ?error,
            "Could not ask the authoritative server over encryption; it is asked in plaintext"
        );
    }
    memory_of(key.0.ip()).record(key, outcome, Instant::now());
}

/// A kept connection left the query unanswered. One that stayed open but silent is not kept again
/// for its server.
fn retrying(key: &PoolKey, error: &ForwardError) {
    if matches!(error, ForwardError::Timeout) {
        pool().stop_reusing(key);
    }
    onetdns_core::debug!(event = "forward.conn_retry",
        transport = if key.2 == Encryption::Dot { "adot" } else { "adoq" },
        addr = %key.1,
        reason = ?error,
        "Could not reuse the existing connection; retrying on a new one"
    );
}

fn ask_dot(
    endpoint: SocketAddr,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    deadline: Instant,
) -> Result<Message, ForwardError> {
    let key = (
        crate::connect::outgoing_bind(endpoint),
        endpoint,
        Encryption::Dot,
    );
    if let Some(EncryptedConn::Dot(mut conn)) = take_idle(&key) {
        let first_try = conn.kept_try_until(deadline);
        match dot::roundtrip(&mut conn, wire, wire_id, request, first_try) {
            Ok(response) => {
                put_idle(key, EncryptedConn::Dot(conn));
                return Ok(response);
            }
            Err(error) => retrying(&key, &error),
        }
    }
    let mut conn = connect_dot(endpoint, deadline)?;
    let response = dot::roundtrip(&mut conn, wire, wire_id, request, deadline)?;
    put_idle(key, EncryptedConn::Dot(conn));
    Ok(response)
}

/// Tickets arrive after the handshake, so any answered exchange may bring one.
fn put_idle(key: PoolKey, mut conn: EncryptedConn) {
    if let EncryptedConn::Doq(doq) = &mut conn {
        if let Some(ticket) = doq.take_new_session() {
            tickets().keep(key.1, ticket);
        }
    }
    pool().put(key, conn);
}

/// One query over DoQ that never blocks: `advance` does what the socket allows, and the caller
/// waits on `socket` until `wake_by`, so one thread can drive several. Asks over a kept connection
/// first; a kept connection may have died, or its server may answer no second query on it while
/// its QUIC stack still acknowledges, so it is given up unless answered within the silence limit,
/// and a failure retries on a new one.
///
/// The outcome is recorded when the exchange ends, in `close` or in a failed `start`. One dropped
/// before it ends records nothing: whether the server would have answered is unknown.
pub(crate) struct DoqExchange {
    key: PoolKey,
    wire: Vec<u8>,
    deadline: Instant,
    /// The exchange's whole time, which decides what a timeout says about the server.
    timeout: Duration,
    conn: Box<DoqConn>,
    kept: bool,
    /// When this connection's try ends.
    until: Instant,
    asked: Option<doq::Asked>,
}

impl DoqExchange {
    pub(crate) fn start(
        endpoint: SocketAddr,
        wire: &[u8],
        deadline: Instant,
        timeout: Duration,
    ) -> Result<Self, ForwardError> {
        let key = (
            crate::connect::outgoing_bind(endpoint),
            endpoint,
            Encryption::Doq,
        );
        let (conn, kept, until) = match take_idle(&key) {
            Some(EncryptedConn::Doq(conn)) => {
                let until = crate::deadline::kept_try_until(conn.rtt(), deadline);
                (conn, true, until)
            }
            _ => {
                let conn = connect_doq(key.0, endpoint, deadline).inspect_err(|error| {
                    settle((endpoint, Encryption::Doq), timeout, Some(error));
                })?;
                (conn, false, deadline)
            }
        };
        Ok(DoqExchange {
            key,
            wire: wire.to_vec(),
            deadline,
            timeout,
            conn,
            kept,
            until,
            asked: None,
        })
    }

    pub(crate) fn socket(&self) -> &std::net::UdpSocket {
        self.conn.socket()
    }

    /// When `advance` next has something to do even if the socket stays quiet.
    pub(crate) fn wake_by(&self) -> Instant {
        let mut at = self.until;
        if let Some(timer) = self.conn.next_timer() {
            at = at.min(timer);
        }
        if let Some(due) = self.asked.as_ref().and(self.conn.liveness_due()) {
            at = at.min(due);
        }
        at
    }

    /// Does what the socket allows without waiting. Some once the exchange is over; `close` it then.
    pub(crate) fn advance(&mut self, request: &Message) -> Option<Result<Message, ForwardError>> {
        loop {
            let error = match self.step(request) {
                Some(Ok(answer)) => return Some(Ok(answer)),
                Some(Err(error)) => error,
                None if Instant::now() < self.until => return None,
                None => ForwardError::Timeout,
            };
            if !self.kept {
                return Some(Err(error));
            }
            retrying(&self.key, &error);
            match connect_doq(self.key.0, self.key.1, self.deadline) {
                Ok(conn) => {
                    self.conn = conn;
                    self.kept = false;
                    self.until = self.deadline;
                    self.asked = None;
                }
                Err(error) => return Some(Err(error)),
            }
        }
    }

    fn step(&mut self, request: &Message) -> Option<Result<Message, ForwardError>> {
        if self.asked.is_none() {
            match self.conn.try_ask(&self.wire) {
                Ok(Some(asked)) => self.asked = Some(asked),
                Ok(None) => return None,
                Err(error) => return Some(Err(error)),
            }
        }
        let asked = self.asked.as_ref()?;
        self.conn.poll_answer(asked, request)
    }

    /// Records the outcome, and keeps the connection when its answer came.
    pub(crate) fn close(self, result: &Result<Message, ForwardError>) {
        settle(
            (self.key.1, Encryption::Doq),
            self.timeout,
            result.as_ref().err(),
        );
        if result.is_ok() {
            put_idle(self.key, EncryptedConn::Doq(self.conn));
        }
    }

    /// Waits out the exchange on this thread.
    pub(crate) fn run(mut self, request: &Message) -> Result<Message, ForwardError> {
        let result = loop {
            if let Some(result) = self.advance(request) {
                break result;
            }
            let left = self.wake_by().saturating_duration_since(Instant::now());
            if let Err(error) = onetdns_core::poll::readable(self.socket(), left) {
                break Err(crate::io_err(error));
            }
        };
        self.close(&result);
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::hash::BuildHasher;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use onetdns_proto::{Name, RData, Record, RecordType};
    use onetdns_quic::params::TransportParams;
    use onetdns_quic::Connection;
    use onetdns_tls::ServerResumption;
    use onetdns_tls::{server_handshake, signer_from_pkcs8_der, ServerConfig};

    use crate::quicdrive::random_cid;

    const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);

    fn query(name: &str) -> Message {
        Message::query(0x4242, Name::from_str(name).unwrap(), RecordType::A)
    }

    fn status(key: Key) -> Option<Status> {
        memory_of(key.0.ip()).status.peek(&ByServer(key)).copied()
    }

    #[test]
    fn a_probe_past_the_cap_leaves_the_server_free_to_probe() {
        static FULL: AtomicUsize = AtomicUsize::new(MAX_PROBES);
        static FREE: AtomicUsize = AtomicUsize::new(0);
        let keys = OpportunisticEncryption::default().keys(IpAddr::from([192, 0, 2, 9]));

        assert!(ProbeSlot::claim(keys, &FULL).is_none());
        assert_eq!(
            status(keys[0]),
            None,
            "자리가 없어 묻지 않은 서버를 조사 중으로 남기면 다시는 조사하지 않습니다"
        );

        let slot = ProbeSlot::claim(keys, &FREE).expect("a free slot");
        assert_eq!(status(keys[0]), Some(Status::Probing));
        drop(slot);
        assert_eq!(status(keys[0]), None);
        assert_eq!(FREE.load(Ordering::Relaxed), 0);
    }

    /// A closed UDP port reports nothing on Windows, so a probe reaches DoT only once DoQ has
    /// timed out.
    const PROBED: Duration = Duration::from_secs(10);

    fn wait_until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
        let until = Instant::now() + limit;
        while Instant::now() < until {
            if done() {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        done()
    }

    /// Named for no address the client knows, so a handshake that completes proves nothing was
    /// checked.
    fn server_config(alpn: &[u8], resumption: Option<ServerResumption>) -> Arc<ServerConfig> {
        let ck = rcgen::generate_simple_self_signed(vec!["unrelated.test".to_string()]).unwrap();
        let (sign_scheme, sign) = signer_from_pkcs8_der(&ck.key_pair.serialize_der()).unwrap();
        Arc::new(ServerConfig {
            cert_chain: vec![ck.cert.der().to_vec()],
            sign_scheme,
            sign,
            alpn: vec![alpn.to_vec()],
            client_ca: None,
            resumption,
            key_exchange: Default::default(),
        })
    }

    fn answer(query: &[u8]) -> Vec<u8> {
        let request = Message::parse(query).unwrap();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.questions = request.questions.clone();
        if let Some(question) = request.questions.first() {
            response
                .answers
                .push(Record::new(question.name.clone(), 60, RData::A(ANSWER)));
        }
        response.try_encode().unwrap()
    }

    /// Counts connections.
    fn dot_server() -> (SocketAddr, Arc<AtomicUsize>) {
        let cfg = server_config(b"dot", None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = accepts.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                let cfg = cfg.clone();
                thread::spawn(move || {
                    let Ok(mut tls) = server_handshake(&mut stream, &cfg) else {
                        return;
                    };
                    let mut buf = Vec::new();
                    loop {
                        let framed_len = |buf: &[u8]| {
                            (buf.len() >= 2)
                                .then(|| 2 + usize::from(u16::from_be_bytes([buf[0], buf[1]])))
                        };
                        while framed_len(&buf).is_none_or(|len| buf.len() < len) {
                            match tls.read_app(&mut stream) {
                                Ok(chunk) if !chunk.is_empty() => buf.extend_from_slice(&chunk),
                                _ => return,
                            }
                        }
                        let len = framed_len(&buf).unwrap();
                        let out = answer(&buf[2..len]);
                        buf.drain(..len);
                        let mut framed = (out.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&out);
                        if tls.write_app(&mut stream, &framed).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, accepts)
    }

    fn doq_server() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        doq_server_answering(usize::MAX)
    }

    /// Issues tickets and accepts early data, and answers `per_connection` queries on each
    /// connection. Counts peers, and the queries that came in accepted early data.
    fn doq_server_answering(
        per_connection: usize,
    ) -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let mut resumption = ServerResumption::secure_default();
        resumption.max_early_data = 0xffff_ffff;
        let cfg = server_config(b"doq", Some(resumption));
        let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = sock.local_addr().unwrap();
        let peers = Arc::new(AtomicUsize::new(0));
        let early = Arc::new(AtomicUsize::new(0));
        let (counted, counted_early) = (peers.clone(), early.clone());
        thread::spawn(move || {
            let mut conns: HashMap<SocketAddr, (Connection, usize)> = HashMap::new();
            let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let (conn, answered) = conns.entry(peer).or_insert_with(|| {
                    counted.fetch_add(1, Ordering::SeqCst);
                    let conn = Connection::new_server(
                        cfg.clone(),
                        random_cid(),
                        TransportParams::server_defaults(),
                    );
                    (conn, 0)
                });
                if conn.recv_datagram(&mut buf[..n]).is_err() {
                    conns.remove(&peer);
                    continue;
                }
                while let Some((stream, query)) = conn.next_stream_request() {
                    if conn.early_data_accepted() {
                        counted_early.fetch_add(1, Ordering::SeqCst);
                    }
                    if *answered < per_connection {
                        *answered += 1;
                        let _ = conn.send_dns_message(stream, &answer(&query));
                    }
                }
                let mut datagram = Vec::new();
                while conn.next_datagram(&mut datagram) {
                    let _ = sock.send_to(&datagram, peer);
                }
            }
        });
        (addr, peers, early)
    }

    fn closed_tcp_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn closed_udp_port() -> u16 {
        onetdns_core::udp::bind(([127, 0, 0, 1], 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn memory_keeps_answers_for_persistence_and_failures_for_damping() {
        let server = SocketAddr::from(([192, 0, 2, 1], 853));
        let doq = (server, Encryption::Doq);
        let dot = (server, Encryption::Dot);
        let keys = [doq, dot];
        let hasher = RandomState::new();
        let hash = hasher.hash_one(server.ip());
        let mut memory = Memory::with_hasher(8, &hasher);
        let start = Instant::now();

        assert_eq!(memory.claim_probe(hash, keys, start), Some(doq));
        assert_eq!(
            memory.claim_probe(hash, keys, start),
            None,
            "one probe at a time"
        );
        memory.record(doq, Outcome::Failed, start);
        assert_eq!(memory.route(hash, keys, start), None);
        assert_eq!(
            memory.claim_probe(hash, keys, start),
            Some(dot),
            "DoQ is damped"
        );
        memory.record(dot, Outcome::Answered, start);
        assert_eq!(memory.route(hash, keys, start), Some(dot));
        assert_eq!(
            memory.claim_probe(hash, keys, start + DAMPING),
            None,
            "nothing is probed while DoT answers"
        );

        let later = start + PERSISTENCE;
        assert_eq!(
            memory.route(hash, keys, later),
            None,
            "the answer is too old"
        );
        assert_eq!(
            memory.claim_probe(hash, keys, later),
            Some(doq),
            "DoQ is probed again"
        );
    }

    #[test]
    fn encrypted_servers_name_each_server_once() {
        let server = SocketAddr::from(([192, 0, 2, 5], 853));
        {
            let mut memory = memory_of(server.ip());
            let now = Instant::now();
            memory.record((server, Encryption::Doq), Outcome::Answered, now);
            memory.record((server, Encryption::Dot), Outcome::Answered, now);
        }
        let listed: Vec<_> = encrypted_servers()
            .into_iter()
            .filter(|(ip, _)| *ip == server.ip())
            .collect();
        assert_eq!(
            listed,
            [(server.ip(), Encryption::Doq)],
            "queries go over DoQ when both answer"
        );
    }

    #[test]
    fn a_short_timeout_drops_a_success_but_not_a_failure_or_a_probe() {
        let dot = (SocketAddr::from(([192, 0, 2, 2], 853)), Encryption::Dot);
        let doq = (dot.0, Encryption::Doq);
        let hasher = RandomState::new();
        let hash = hasher.hash_one(dot.0.ip());
        let mut memory = Memory::with_hasher(8, &hasher);
        let now = Instant::now();

        memory.record(dot, Outcome::Answered, now);
        memory.record(dot, Outcome::CutShort, now);
        assert_eq!(memory.status.peek(&ByServer(dot)), None);

        memory.record(dot, Outcome::Failed, now);
        memory.record(dot, Outcome::CutShort, now);
        assert_eq!(
            memory.status.peek(&ByServer(dot)),
            Some(&Status::Failed(now))
        );

        assert_eq!(memory.claim_probe(hash, [dot, doq], now), Some(doq));
        memory.record(doq, Outcome::CutShort, now);
        assert_eq!(memory.status.peek(&ByServer(doq)), Some(&Status::Probing));
        memory.release(doq);
        assert_eq!(memory.status.peek(&ByServer(doq)), None);
    }

    #[test]
    fn a_server_offering_only_dot_is_asked_over_it_after_one_probe() {
        let (endpoint, accepts) = dot_server();
        let doq_port = closed_udp_port();
        let encryption = OpportunisticEncryption::with_ports(endpoint.port(), doq_port);
        let server = endpoint.ip();
        assert_eq!(encryption.route(server), None);

        encryption.probe(server, &query("probe.test"));
        assert!(wait_until(PROBED, || encryption.route(server).is_some()));
        let route = encryption.route(server).unwrap();
        assert_eq!(
            route,
            EncryptedRoute {
                endpoint,
                encryption: Encryption::Dot
            }
        );
        assert!(matches!(
            status((SocketAddr::new(server, doq_port), Encryption::Doq)),
            Some(Status::Failed(_))
        ));

        let response = crate::authority::query_server_over(
            route.endpoint,
            &query("next.test"),
            Duration::from_secs(2),
            route.transport(),
            true,
        )
        .unwrap();
        assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "the query reuses the probe's connection"
        );
    }

    #[test]
    fn a_server_offering_doq_is_asked_over_it_before_dot_is_tried() {
        let (endpoint, peers, _) = doq_server();
        let dot_port = closed_tcp_port();
        let encryption = OpportunisticEncryption::with_ports(dot_port, endpoint.port());
        let server = endpoint.ip();

        encryption.probe(server, &query("probe.test"));
        assert!(wait_until(Duration::from_secs(5), || encryption
            .route(server)
            .is_some()));
        let route = encryption.route(server).unwrap();
        assert_eq!(route.encryption, Encryption::Doq);
        assert_eq!(
            status((SocketAddr::new(server, dot_port), Encryption::Dot)),
            None
        );

        let response = crate::authority::query_server_over(
            route.endpoint,
            &query("next.test"),
            Duration::from_secs(2),
            route.transport(),
            true,
        )
        .unwrap();
        assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
        assert_eq!(peers.load(Ordering::SeqCst), 1);
    }

    #[test]
    /// The probe's handshake leaves a ticket; once its connection is gone, the next query resumes
    /// and goes out as early data the server accepts.
    fn a_new_doq_connection_resumes_with_the_query_in_early_data() {
        let (endpoint, peers, early) = doq_server();
        let encryption = OpportunisticEncryption::with_ports(closed_tcp_port(), endpoint.port());
        let server = endpoint.ip();
        encryption.probe(server, &query("probe.test"));
        assert!(wait_until(Duration::from_secs(5), || encryption
            .route(server)
            .is_some()));
        let route = encryption.route(server).unwrap();
        let pooled = (
            crate::connect::outgoing_bind(endpoint),
            endpoint,
            Encryption::Doq,
        );
        drop(pool().take(&pooled));

        let response = crate::authority::query_server_over(
            route.endpoint,
            &query("resumed.test"),
            Duration::from_secs(2),
            route.transport(),
            true,
        )
        .unwrap();
        assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
        assert_eq!(peers.load(Ordering::SeqCst), 2);
        assert_eq!(early.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn tickets_hold_no_more_than_their_bytes() {
        let bytes = 4 << 20;
        let mut tickets = Tickets::new(bytes);
        let largest = TlsSession {
            server_name: String::new(),
            suite: 0,
            psk: Vec::new(),
            ticket: vec![0; usize::from(u16::MAX)],
            lifetime_secs: 3600,
            age_add: 0,
            max_early_data: 0,
            alpn: None,
            server_transport_params: vec![0; usize::from(u16::MAX)],
            obtained_at_ms: onetdns_core::unix_now_ms(),
        };
        let servers = u8::try_from(2 * bytes / (TICKETS_PER_SERVER * largest.footprint())).unwrap();
        for server in 0..servers {
            for _ in 0..TICKETS_PER_SERVER {
                tickets.keep(([192, 0, 2, server], 853).into(), largest.clone());
            }
        }
        let held: usize = tickets
            .0
            .iter()
            .flat_map(|(_, stack)| stack)
            .map(TlsSession::footprint)
            .sum();
        assert!(held > 0, "티켓을 하나도 쥐지 않았습니다");
        assert!(
            held <= bytes,
            "티켓이 받은 바이트보다 많이 쥐었습니다: {held} > {bytes}"
        );
    }

    #[test]
    fn statuses_and_tickets_take_their_parts() {
        let part = server_table_bytes();
        let entry = BoundedMap::<ByServer, Status>::ENTRY_BYTES;
        let statuses = entry
            * memory()
                .each()
                .map(|shard| shard.status.cap())
                .sum::<usize>();
        assert!(
            statuses <= part && statuses + entry > part,
            "상태가 제 몫을 쓰지 않습니다: {statuses} / {part}"
        );
        let lightest = Tickets::PLACE + std::mem::size_of::<TlsSession>();
        assert_eq!(
            tickets().0.cap(),
            part / lightest,
            "티켓이 제 몫을 쓰지 않습니다"
        );
    }

    fn doq_query(endpoint: SocketAddr, name: &str) -> crate::AuthorityQuery {
        crate::AuthorityQuery::start(
            endpoint,
            &Arc::new(query(name)),
            Duration::from_secs(3),
            AuthorityTransport::Encrypted(Encryption::Doq),
            false,
        )
    }

    fn drive(asked: &mut crate::AuthorityQuery) -> Result<Message, ForwardError> {
        loop {
            if let Some(result) = asked.poll() {
                return result;
            }
            crate::wait_any(std::iter::once(&*asked), asked.deadline());
        }
    }

    #[test]
    fn a_doq_authority_query_moves_only_when_polled_and_keeps_its_connection() {
        let (endpoint, peers, _) = doq_server();
        let mut asked = doq_query(endpoint, "doq-here.test");
        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            peers.load(Ordering::SeqCst),
            0,
            "부르지 않았는데 연결을 열었습니다. 다른 스레드가 교환을 돌립니다"
        );
        let response = drive(&mut asked).expect("DoQ로 답을 받아야 합니다");
        assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
        drive(&mut doq_query(endpoint, "doq-kept.test")).expect("DoQ로 답을 받아야 합니다");
        assert_eq!(
            peers.load(Ordering::SeqCst),
            1,
            "답을 받은 연결을 다음 질의에 쓰지 않았습니다"
        );
        assert!(matches!(
            status((endpoint, Encryption::Doq)),
            Some(Status::Answered(_))
        ));
    }

    #[test]
    fn a_doq_authority_query_leaves_a_silent_kept_connection_before_its_deadline() {
        let (endpoint, peers, _) = doq_server_answering(1);
        drive(&mut doq_query(endpoint, "first.test")).expect("첫 질의");
        let started = Instant::now();
        drive(&mut doq_query(endpoint, "second.test"))
            .expect("답하지 않는 연결을 버리고 새 연결로 물어야 합니다");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "이어 둔 연결의 침묵 한도에 깨어나지 않고 질의 기한까지 기다렸습니다"
        );
        assert_eq!(peers.load(Ordering::SeqCst), 2);
    }

    #[test]
    /// Whether the server would have answered is unknown, so nothing is recorded; the resolver
    /// reports a query that outlasted its patience instead.
    fn a_dropped_doq_query_records_nothing_and_an_outlasted_one_drops_the_route() {
        let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let endpoint = silent.local_addr().unwrap();
        let key = (endpoint, Encryption::Doq);
        memory_of(key.0.ip()).record(key, Outcome::Answered, Instant::now());

        let mut asked = doq_query(endpoint, "dropped.test");
        assert!(asked.poll().is_none());
        drop(asked);
        assert!(
            matches!(status(key), Some(Status::Answered(_))),
            "버린 질의가 결과를 남겼습니다"
        );

        OpportunisticEncryption::with_ports(closed_tcp_port(), endpoint.port()).outlasted(
            EncryptedRoute {
                endpoint,
                encryption: Encryption::Doq,
            },
        );
        assert_eq!(status(key), None, "인내 시간을 넘긴 경로가 남았습니다");
    }

    #[test]
    fn a_server_that_resets_is_not_probed_again_within_damping() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = accepts.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        let doq_port = closed_udp_port();
        let encryption = OpportunisticEncryption::with_ports(endpoint.port(), doq_port);
        let server = endpoint.ip();
        let dot = (endpoint, Encryption::Dot);
        let doq = (SocketAddr::new(server, doq_port), Encryption::Doq);
        let failed = |key| matches!(status(key), Some(Status::Failed(_)));

        encryption.probe(server, &query("first.test"));
        assert!(wait_until(PROBED, || failed(doq) && failed(dot)));

        for _ in 0..3 {
            encryption.probe(server, &query("again.test"));
        }
        thread::sleep(Duration::from_millis(200));
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
        assert!(failed(dot) && failed(doq));
        assert_eq!(encryption.route(server), None);
    }

    #[test]
    fn a_timeout_counts_as_failure_only_with_the_probe_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        thread::spawn(move || {
            let mut held = Vec::new();
            for stream in listener.incoming() {
                held.push(stream);
            }
        });
        let key = (endpoint, Encryption::Dot);
        let request = query("silent.test");
        let wire = request.try_encode().unwrap();
        let ask = |timeout| {
            exchange(
                endpoint,
                Encryption::Dot,
                &wire,
                request.header.id,
                &request,
                timeout,
            )
        };

        memory_of(key.0.ip()).record(key, Outcome::Answered, Instant::now());
        assert!(matches!(
            ask(Duration::from_millis(300)),
            Err(ForwardError::Timeout)
        ));
        assert_eq!(status(key), None);

        assert!(matches!(ask(PROBE_TIMEOUT), Err(ForwardError::Timeout)));
        assert!(matches!(status(key), Some(Status::Failed(_))));
    }
}
