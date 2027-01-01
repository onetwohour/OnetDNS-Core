//! The certificate is not checked, so an attacker on the path still sees the queries.

pub(crate) mod tickets;

use std::collections::hash_map::RandomState;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::{MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use onetdns_core::{BoundedMap, Sharded};

use crate::idle::server_table_bytes;
use crate::ForwardError;

/// RFC 9539 default.
const PERSISTENCE: Duration = Duration::from_secs(3 * 24 * 60 * 60);

/// RFC 9539 default.
const DAMPING: Duration = Duration::from_secs(24 * 60 * 60);

/// RFC 9539 default.
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Encryption {
    Dot,
    Doq,
}

impl Encryption {
    /// DoQ first: resumed, it carries the query in its first flight.
    const ALL: [Encryption; 2] = [Encryption::Doq, Encryption::Dot];

    /// TCP, TLS 1.3 and the query; or the QUIC handshake and the query.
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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedRoute {
    pub endpoint: SocketAddr,
    pub encryption: Encryption,
}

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
    pub fn with_ports(dot_port: u16, doq_port: u16) -> Self {
        Self { dot_port, doq_port }
    }

    pub(crate) fn endpoints(self, server: IpAddr, answered: bool) -> Endpoints {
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

    pub fn route(self, server: IpAddr, now: Instant) -> Option<EncryptedRoute> {
        let endpoints = self.endpoints(server, true);
        memory()
            .lock_hashed(endpoints.hash)
            .route(&endpoints, now)
            .map(|(endpoint, encryption)| EncryptedRoute {
                endpoint,
                encryption,
            })
    }

    /// Drops a success, but is no failure.
    pub fn outlasted(self, route: EncryptedRoute, now: Instant) {
        memory_of(route.endpoint.ip()).record(
            (route.endpoint, route.encryption),
            Outcome::CutShort,
            now,
        );
    }
}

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

pub(crate) type Key = (SocketAddr, Encryption);

pub(crate) struct Endpoints {
    pub keys: [Key; 2],
    pub(crate) hash: u64,
    answered: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Probing,

    Answered(Instant),

    Failed(Instant),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Encrypted,
    Probing,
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

    CutShort,
}

/// Hashes as the server's IP, so both of its endpoints share a shard.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ByServer(Key);

impl Hash for ByServer {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0 .0.ip().hash(state);
    }
}

pub(crate) struct Memory {
    status: BoundedMap<ByServer, Status>,
}

impl Memory {
    fn with_hasher(capacity: usize, hasher: &RandomState) -> Self {
        Self {
            status: BoundedMap::with_hasher(capacity, hasher.clone()),
        }
    }

    pub fn state(&mut self, server: &Endpoints, key: Key, now: Instant) -> Option<State> {
        let status = self.status.get_hashed(server.hash, &ByServer(key));
        status.map(|status| status.state(now))
    }

    fn route(&mut self, server: &Endpoints, now: Instant) -> Option<Key> {
        let mut keys = server.keys.into_iter();
        keys.find(|&key| self.state(server, key, now) == Some(State::Encrypted))
    }

    pub(crate) fn claim_probe(&mut self, server: &Endpoints, now: Instant) -> Option<Key> {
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

    pub(crate) fn release(&mut self, key: Key) {
        if self.status.peek(&ByServer(key)) == Some(&Status::Probing) {
            self.status.pop(&ByServer(key));
        }
    }
}

pub(crate) fn memory() -> &'static Sharded<Memory> {
    static MEMORY: OnceLock<Sharded<Memory>> = OnceLock::new();
    MEMORY.get_or_init(|| {
        let statuses = server_table_bytes() / BoundedMap::<ByServer, Status>::ENTRY_BYTES;
        Sharded::with_hasher(statuses, Memory::with_hasher)
    })
}

fn memory_of(server: IpAddr) -> MutexGuard<'static, Memory> {
    memory().lock(&server)
}

/// A timeout shorter than a probe's says nothing, and neither does having no socket.
pub(crate) fn settle(key: Key, timeout: Duration, error: Option<&ForwardError>, now: Instant) {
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
    memory_of(key.0.ip()).record(key, outcome, now);
}

#[cfg(test)]
#[path = "../tests/unit/opportunistic.rs"]
mod tests;
