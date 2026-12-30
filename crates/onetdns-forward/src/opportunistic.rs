//! Opportunistic encryption to authoritative servers (RFC 9539). A server is asked over DoT or DoQ
//! only after a probe got an answer that way; until then, and whenever encryption fails, it is
//! asked in plaintext. The certificate is not checked, so this hides queries from passive observers
//! but not from an attacker on the path.

mod probe;
pub(crate) mod tickets;

use std::collections::hash_map::RandomState;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::{MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::{BoundedMap, Sharded};
use onetdns_proto::Message;

use crate::idle::server_table_bytes;
use crate::ForwardError;
use probe::Probe;

/// How long an answer over encryption keeps a server on the encrypted path (RFC 9539 default).
const PERSISTENCE: Duration = Duration::from_secs(3 * 24 * 60 * 60);

/// How long a failure keeps a server off it (RFC 9539 default).
const DAMPING: Duration = Duration::from_secs(24 * 60 * 60);

/// The RFC 9539 default. A query's own exchange usually has less; a timeout there only drops a
/// success, so a probe with this timeout decides.
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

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

    /// Also its ALPN.
    pub fn name(self) -> &'static str {
        match self {
            Encryption::Dot => "dot",
            Encryption::Doq => "doq",
        }
    }
}

/// Where to ask a server over encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedRoute {
    pub endpoint: SocketAddr,
    pub encryption: Encryption,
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

    fn endpoints(self, server: IpAddr, answered: bool) -> Endpoints {
        Endpoints {
            keys: Encryption::ALL.map(|encryption| {
                let port = match encryption {
                    Encryption::Dot => self.dot_port,
                    Encryption::Doq => self.doq_port,
                };
                (SocketAddr::new(server, port), encryption)
            }),
            hash: memory().hash(&server),
            answered,
        }
    }

    /// Some while the server's last answer over DoT or DoQ is recent.
    pub fn route(self, server: IpAddr) -> Option<EncryptedRoute> {
        let endpoints = self.endpoints(server, true);
        memory()
            .lock_hashed(endpoints.hash)
            .route(&endpoints, Instant::now())
            .map(|(endpoint, encryption)| EncryptedRoute {
                endpoint,
                encryption,
            })
    }

    /// Asks a server that answered in plaintext the same request in the background over each
    /// encryption not known to fail, in order, until one answers, and returns at once. Does nothing
    /// while a route is known, a probe runs, or both failed within `DAMPING`.
    pub fn probe(self, server: IpAddr, request: &Message) {
        self.probe_endpoints(server, true, request);
    }

    /// `probe` for a server a zone names that has not answered. Anyone's address may be named, so
    /// only DoT is tried, which starts with a SYN no larger than the query a plaintext server gets.
    /// The first packet of DoQ is many times that.
    pub fn probe_unanswered(self, server: IpAddr, request: &Message) {
        self.probe_endpoints(server, false, request);
    }

    fn probe_endpoints(self, server: IpAddr, answered: bool, request: &Message) {
        if let Some(probe) = Probe::claim(self.endpoints(server, answered), request) {
            probe.run();
        }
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

/// Where a server may be asked over encryption, in the order tried.
struct Endpoints {
    keys: [Key; 2],
    /// The server's hash in `memory`.
    hash: u64,
    /// Whether the server answered in plaintext, so that packets sent to it go to a server.
    answered: bool,
}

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

/// Per encrypted endpoint, the RFC 9539 state reduced to what changes a decision. It hashes with
/// the hasher the memory was built with.
struct Memory {
    status: BoundedMap<ByServer, Status>,
}

impl Memory {
    fn with_hasher(capacity: usize, hasher: &RandomState) -> Self {
        Self {
            status: BoundedMap::with_hasher(capacity, hasher.clone()),
        }
    }

    fn state(&mut self, server: &Endpoints, key: Key, now: Instant) -> Option<State> {
        let status = self.status.get_hashed(server.hash, &ByServer(key));
        status.map(|status| status.state(now))
    }

    fn route(&mut self, server: &Endpoints, now: Instant) -> Option<Key> {
        let mut keys = server.keys.into_iter();
        keys.find(|&key| self.state(server, key, now) == Some(State::Encrypted))
    }

    /// The endpoint to probe now, marked as probing. None while one answers, one is being probed,
    /// or all to be tried failed within `DAMPING`.
    fn claim_probe(&mut self, server: &Endpoints, now: Instant) -> Option<Key> {
        if self.route(server, now).is_some() {
            return None;
        }
        for key in server.keys {
            match self.state(server, key, now) {
                Some(State::Probing) => return None,
                Some(State::Failed) => {}
                _ if server.answered || key.1 == Encryption::Dot => {
                    self.status.put(ByServer(key), Status::Probing);
                    return Some(key);
                }
                _ => {}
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

/// Records how an exchange given `timeout` ended, `error` None for an answer. A timeout shorter
/// than a probe's says nothing about the server, and neither does having no socket to ask it with,
/// which leaves the record as it is.
pub(crate) fn settle(key: Key, timeout: Duration, error: Option<&ForwardError>) {
    let outcome = match error {
        Some(ForwardError::Busy) => return,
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

#[cfg(test)]
#[path = "../tests/unit/opportunistic.rs"]
mod tests;
