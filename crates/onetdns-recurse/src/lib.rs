mod alias;
mod exchange;
mod infra;
mod keys;
mod nameservers;
pub mod reactor;
mod resolve;
mod response;
mod settings;
#[cfg(test)]
#[path = "../tests/unit/testing.rs"]
mod testing;
mod trace;
mod ttl;
mod validate;
mod walk;

pub use resolve::{NameServers, Resolved, MAX_TOTAL_QUERIES};
pub use settings::default_roots;
pub use validate::{validation_bogus_total, VALIDATION_BOGUS_TOTAL};

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use onetdns_core::{BoundedMap, IpNet, Sharded};
use onetdns_proto::Name;

use infra::{InfraKey, InfraStat};
use keys::{DnskeyEntry, ValidatedKeyEntry};
use nameservers::{DelegationEntry, NsAddrEntry};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecurseError {
    NoResponse,

    TooManyReferrals,

    TooManyCnames,

    TooManyDnames,

    TooManyQueries,

    NoReachableNs,

    /// Says nothing about the name or its servers.
    Busy,
}

impl RecurseError {
    pub(crate) fn is_shortage(&self) -> bool {
        matches!(self, Self::Busy | Self::TooManyQueries)
    }
}

impl std::fmt::Display for RecurseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            RecurseError::NoResponse => "The queried server did not respond",
            RecurseError::TooManyReferrals => "Followed too many delegations",
            RecurseError::TooManyQueries => "Query needs too many upstream queries",
            RecurseError::TooManyCnames => "Followed too many CNAMEs",
            RecurseError::TooManyDnames => "Followed too many DNAMEs",
            RecurseError::NoReachableNs => "No reachable name server",
            RecurseError::Busy => "No socket was free to ask the authoritative servers",
        };
        write!(f, "{s}")
    }
}

impl std::error::Error for RecurseError {}

pub struct Recursor {
    roots: Vec<SocketAddr>,
    /// For the whole resolution, not for each round trip.
    timeout: Duration,

    port: u16,
    max_referrals: usize,
    max_cnames: usize,
    max_dnames: usize,

    max_ns_depth: usize,

    trust_anchors: std::sync::Arc<onetdns_core::SnapshotCell<Vec<onetdns_dnssec::Ds>>>,

    strict: bool,

    permissive: bool,

    caps_for_id: bool,

    /// Shared, so it survives a reload: interception belongs to the network, not the config.
    authority_tcp: std::sync::Arc<std::sync::atomic::AtomicBool>,

    /// Cannot be combined with 0x20.
    lowercase_outgoing: bool,

    opportunistic: Option<onetdns_forward::OpportunisticEncryption>,

    ignore_cd: bool,

    deny_servers: Vec<IpNet>,

    allow_servers: Vec<IpNet>,

    do_ip4: bool,
    do_ip6: bool,
    prefer_ip6: bool,
    prefer_ip4: bool,

    qname_min_strict: bool,

    harden_referral_path: bool,

    domain_insecure: Vec<Name>,

    root_key_sentinel: bool,

    nsec3_max_iterations: u16,

    recursive_cache_ttl_max: u32,

    /// Per zone: whether a server serves it, not whether it is up.
    infra: Sharded<BoundedMap<InfraKey, InfraStat>>,

    /// Per address: the RTT belongs to the path, not to the zone.
    rtt: Sharded<BoundedMap<IpAddr, u32>>,

    ns_addr_cache: Sharded<BoundedMap<Vec<u8>, NsAddrEntry>>,

    deleg_cache: Sharded<BoundedMap<Vec<u8>, DelegationEntry>>,

    dnskey_cache: Sharded<BoundedMap<Vec<u8>, DnskeyEntry>>,
    validated_keys: Sharded<BoundedMap<Vec<u8>, ValidatedKeyEntry>>,

    #[cfg(test)]
    ipv6_route: Option<bool>,
}
