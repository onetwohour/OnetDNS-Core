//! Iterative recursive resolution: walks delegations down from the root and decides itself which
//! servers to trust. Bailiwick is the core safety property: a referral is followed only when it
//! moves toward the query name and stays inside the current zone; a looser check would let any
//! server hijack another zone. Referrals, CNAMEs, DNAMEs and side queries each have a budget, so
//! one query cannot hold this server indefinitely.

mod alias;
mod exchange;
mod infra;
mod keys;
mod nameservers;
mod resolve;
mod response;
mod settings;
#[cfg(test)]
mod testing;
mod trace;
mod ttl;
mod validate;
mod walk;

pub use resolve::{NsContext, MAX_TOTAL_QUERIES};
pub use settings::default_roots;
pub use validate::{validation_bogus_total, VALIDATION_BOGUS_TOTAL};

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use onetdns_core::{BoundedMap, IpNet, Sharded};
use onetdns_proto::{Name, RecordType};

use infra::{InfraKey, InfraStat};
use keys::{DnskeyEntry, ValidatedKeyEntry};
use nameservers::{DelegationEntry, NsAddrEntry};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecurseError {
    NoRoots,

    NoResponse,

    /// Referral budget spent; possibly a delegation loop.
    TooManyReferrals,

    TooManyCnames,

    TooManyDnames,

    /// Side queries resolving name server addresses exceeded their budget.
    TooManyQueries,

    /// Every delegated server failed to answer or was lame; passed on to the client as is.
    NoReachableNs,

    /// DNSSEC validation failed; the answer must not go out.
    Bogus,

    /// A server went unasked because no socket was free, so the failure says nothing about the
    /// name or its servers.
    Busy,
}

impl std::fmt::Display for RecurseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            RecurseError::NoRoots => "No root server hints",
            RecurseError::NoResponse => "The queried server did not respond",
            RecurseError::TooManyReferrals => "Followed too many delegations",
            RecurseError::TooManyQueries => "Query needs too many upstream queries",
            RecurseError::TooManyCnames => "Followed too many CNAMEs",
            RecurseError::TooManyDnames => "Followed too many DNAMEs",
            RecurseError::NoReachableNs => "No reachable name server",
            RecurseError::Bogus => "DNSSEC validation failed",
            RecurseError::Busy => "No socket was free to ask the authoritative servers",
        };
        write!(f, "{s}")
    }
}

impl std::error::Error for RecurseError {}

/// Shared across threads; every cache sits behind a mutex held briefly on the query path.
pub struct Recursor {
    roots: Vec<SocketAddr>,
    /// Deadline for the whole resolution, not each round trip.
    timeout: Duration,

    /// Not 53 only in tests.
    port: u16,
    max_referrals: usize,
    max_cnames: usize,
    max_dnames: usize,

    /// How deep name server address lookups may nest.
    max_ns_depth: usize,

    /// Swapped atomically, since automatic updates change it from outside.
    trust_anchors: std::sync::Arc<onetdns_core::SnapshotCell<Vec<onetdns_dnssec::Ds>>>,

    /// Treats every validation failure as Bogus.
    strict: bool,

    /// Reports validation failures but still answers. Diagnostic only, not for production.
    permissive: bool,

    /// 0x20 encoding: mixed-case query names make spoofing harder.
    caps_for_id: bool,

    /// Asks authorities over TCP only. Whether UDP 53 is intercepted is a property of the host
    /// network, so the flag is shared with whatever detects it and survives a rebuild on reload.
    authority_tcp: std::sync::Arc<std::sync::atomic::AtomicBool>,

    /// Improves cache hits; cannot be combined with 0x20.
    lowercase_outgoing: bool,

    opportunistic: Option<onetdns_forward::OpportunisticEncryption>,

    /// Always validates, ignoring the client's CD bit.
    ignore_cd: bool,

    deny_servers: Vec<IpNet>,

    /// When non-empty, only these ranges are queried.
    allow_servers: Vec<IpNet>,

    do_ip4: bool,
    do_ip6: bool,
    prefer_ip6: bool,
    prefer_ip4: bool,

    /// Lenient mode falls back to the full name for servers that do not cope with minimization.
    qname_min_strict: bool,

    /// Accepts only name servers the upstream zone handed down.
    harden_referral_path: bool,

    /// Only domains the operator lists explicitly.
    domain_insecure: Vec<Name>,

    /// Lets outsiders check which anchor is in use.
    root_key_sentinel: bool,

    /// Zones above it are not validated.
    nsec3_max_iterations: u16,

    recursive_cache_ttl_max: u32,

    /// Failure history per server and zone, which orders the servers to ask. Timeouts and lame
    /// answers concern whether the server serves that zone, so they are kept per zone.
    infra: Sharded<BoundedMap<InfraKey, InfraStat>>,

    /// Smoothed RTT per address. RTT depends on the path, not the zone; measuring per zone would
    /// treat a server known to be slow in one zone as new in its parent and ask it first.
    rtt: Sharded<BoundedMap<IpAddr, u32>>,

    /// Saves most side queries.
    ns_addr_cache: Sharded<BoundedMap<Vec<u8>, NsAddrEntry>>,

    /// Saves walking down from the root again.
    deleg_cache: Sharded<BoundedMap<Vec<u8>, DelegationEntry>>,

    dnskey_cache: Sharded<BoundedMap<Vec<u8>, DnskeyEntry>>,
    /// Saves walking the whole chain each time.
    validated_keys: Sharded<BoundedMap<Vec<u8>, ValidatedKeyEntry>>,

    /// Queries finishing in the background, so one is never run twice.
    background: std::sync::Mutex<HashSet<(Vec<u8>, RecordType)>>,

    #[cfg(test)]
    /// Stands in for the host's IPv6 route.
    ipv6_route: Option<bool>,
}

#[cfg(unix)]
/// Event-driven resolution lane: the same decisions as the synchronous path without holding a
/// thread.
pub mod reactor;

#[cfg(all(test, unix))]
#[path = "reactor_probe.rs"]
/// Test-only probe measuring the lane's lifetime and resource use.
mod reactor_probe;

#[cfg(all(test, target_os = "linux", target_env = "musl"))]
#[global_allocator]
/// Swapped in test builds only, so the probe can observe allocations.
static PROBE_ALLOC: onetdns_core::talloc::ThreadCachedSystem =
    onetdns_core::talloc::ThreadCachedSystem;
