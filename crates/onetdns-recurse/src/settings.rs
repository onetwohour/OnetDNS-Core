//! Building a recursor: its settings, their defaults, and what they allow.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_core::memory::Holder;
use onetdns_core::{is_globally_routable, BoundedMap, IpNet, Sharded};
use onetdns_proto::{Message, Name, RecordType, ResponseCode};

use crate::exchange::{lowercase_name, randomize_name_case};
use crate::infra::{InfraKey, InfraStat, INFRA_KEY_MAX};
use crate::response::is_within;
use crate::Recursor;

/// What a zone cache charges an entry on average: one datagram's largest answer.
const ZONE_ENTRY_ALLOWANCE: usize = onetdns_forward::UPSTREAM_UDP_PAYLOAD as usize;

/// A cache of zone data. The zone decides how big an entry gets, so entries are charged their
/// memory against a budget of `ZONE_ENTRY_ALLOWANCE` per entry.
fn zone_cache<V>(entries: usize) -> Sharded<BoundedMap<Vec<u8>, V>> {
    Sharded::weighted_maps(entries, ZONE_ENTRY_ALLOWANCE)
}

/// Each of the six caches gets an equal part of the recursion caches' memory.
fn cache_part() -> usize {
    Holder::RecursionCaches.bytes() / 6
}

/// The zone sets the iteration count and the validator must hash that often, so without a cap one
/// query forces arbitrary hashing (CVE-2023-50868, CVE-2026-1519). NSEC3 records above it are left
/// out of proofs and do not authenticate a denial.
const DEFAULT_NSEC3_MAX_ITERATIONS: u16 = onetdns_dnssec::MAX_NSEC3_ITERATIONS;

impl Recursor {
    /// Other settings come from the `with_` methods.
    pub fn new(roots: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self {
            roots,
            timeout,
            port: 53,
            max_referrals: 16,
            max_cnames: 8,
            max_dnames: 8,

            max_ns_depth: 64,
            trust_anchors: std::sync::Arc::new(onetdns_core::SnapshotCell::new(
                std::sync::Arc::new(Vec::new()),
            )),
            strict: false,
            permissive: false,
            caps_for_id: true,
            authority_tcp: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            lowercase_outgoing: false,
            opportunistic: None,
            ignore_cd: true,
            deny_servers: Vec::new(),
            allow_servers: Vec::new(),
            do_ip4: true,
            do_ip6: true,
            prefer_ip6: false,
            prefer_ip4: false,
            qname_min_strict: false,
            harden_referral_path: false,
            domain_insecure: Vec::new(),
            root_key_sentinel: true,
            nsec3_max_iterations: DEFAULT_NSEC3_MAX_ITERATIONS,
            recursive_cache_ttl_max: u32::MAX,
            infra: Sharded::maps(
                cache_part() / (BoundedMap::<InfraKey, InfraStat>::ENTRY_BYTES + INFRA_KEY_MAX),
            ),
            rtt: Sharded::maps(cache_part() / BoundedMap::<IpAddr, u32>::ENTRY_BYTES),
            ns_addr_cache: zone_cache(cache_part() / ZONE_ENTRY_ALLOWANCE),
            deleg_cache: zone_cache(cache_part() / ZONE_ENTRY_ALLOWANCE),
            dnskey_cache: zone_cache(cache_part() / ZONE_ENTRY_ALLOWANCE),
            validated_keys: zone_cache(cache_part() / ZONE_ENTRY_ALLOWANCE),
            background: std::sync::Mutex::new(HashSet::new()),
            #[cfg(test)]
            ipv6_route: None,
        }
    }

    /// The caller owns and flips the flag.
    pub fn with_authority_tcp(
        mut self,
        switch: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.authority_tcp = switch;
        self
    }

    pub fn authority_over_tcp(&self) -> bool {
        self.authority_tcp
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Never above `onetdns_dnssec::MAX_NSEC3_ITERATIONS`.
    pub fn with_nsec3_max_iterations(mut self, max: u16) -> Self {
        self.nsec3_max_iterations = max.min(onetdns_dnssec::MAX_NSEC3_ITERATIONS);
        self
    }

    /// Resizes every cache; 0 keeps the defaults.
    pub fn with_ns_cache_max(mut self, max: usize) -> Self {
        if max > 0 {
            self.infra = Sharded::maps(max);
            self.rtt = Sharded::maps(max);
            self.ns_addr_cache = zone_cache(max);
            self.deleg_cache = zone_cache(max);
            self.dnskey_cache = zone_cache(max);
            self.validated_keys = zone_cache(max);
        }
        self
    }

    pub fn with_recursive_cache_ttl_max(mut self, max: u32) -> Self {
        self.recursive_cache_ttl_max = max;
        self
    }

    pub fn with_ns_lookup_depth(mut self, limit: usize) -> Self {
        if limit > 0 {
            self.max_ns_depth = limit;
        }
        self
    }

    pub fn with_root_key_sentinel(mut self, on: bool) -> Self {
        self.root_key_sentinel = on;
        self
    }

    /// Whether the answer or SERVFAIL comes back depends on the label and on whether this server
    /// trusts that tag, so clients learn the anchor state from the difference. Applied to validated
    /// answers only; an unvalidated one signals nothing. The answer has TTL 0: RFC 5011 may change
    /// the anchors at any time, and a cached answer would report the old ones.
    pub(crate) fn apply_sentinel(&self, qname: &Name, qtype: RecordType, out: &mut Message) {
        if !self.root_key_sentinel || !out.header.authentic_data {
            return;
        }
        if qtype != RecordType::A && qtype != RecordType::AAAA {
            return;
        }
        let Some(first) = qname.labels().first() else {
            return;
        };
        let Some(sentinel) = onetdns_dnssec::RootKeySentinel::parse(first) else {
            return;
        };
        if sentinel.fails(&self.trust_anchors.load()) {
            out.answers.clear();
            out.authorities.clear();
            out.additionals.clear();
            out.header.rcode = ResponseCode::ServFail.0;
            out.header.authentic_data = false;
            return;
        }
        for record in out.answers.iter_mut().chain(out.authorities.iter_mut()) {
            record.ttl = 0;
        }
    }

    pub fn with_ip_family(mut self, do_ip4: bool, do_ip6: bool, prefer: Option<bool>) -> Self {
        self.do_ip4 = do_ip4;
        self.do_ip6 = do_ip6;
        match prefer {
            Some(true) => self.prefer_ip6 = true,
            Some(false) => self.prefer_ip4 = true,
            None => {}
        }
        self
    }

    pub fn with_qname_min_strict(mut self, strict: bool) -> Self {
        self.qname_min_strict = strict;
        self
    }

    /// Asks servers known to answer over DoT or DoQ that way first, with plaintext as the
    /// fallback. The reactor lane asks over UDP only and must stay off while this is set.
    pub fn with_opportunistic_encryption(
        mut self,
        encryption: Option<onetdns_forward::OpportunisticEncryption>,
    ) -> Self {
        self.opportunistic = encryption;
        self
    }

    /// The synchronous path and the reactor lane both call this; if only one did, the setting would
    /// do nothing where the lane is enabled.
    pub(crate) fn apply_outgoing_case(&self, query: &mut Message) {
        for question in &mut query.questions {
            if self.caps_for_id {
                question.name = randomize_name_case(&question.name);
            } else if self.lowercase_outgoing {
                question.name = lowercase_name(&question.name);
            }
        }
    }

    pub fn with_harden_referral_path(mut self, on: bool) -> Self {
        self.harden_referral_path = on;
        self
    }

    /// Only domains the operator lists explicitly.
    pub fn with_domain_insecure(mut self, domains: Vec<Name>) -> Self {
        self.domain_insecure = domains;
        self
    }

    pub(crate) fn is_domain_insecure(&self, name: &Name) -> bool {
        self.domain_insecure.iter().any(|d| is_within(name, d))
    }

    pub(crate) fn family_allowed(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.do_ip4,
            IpAddr::V6(_) => self.do_ip6,
        }
    }

    /// 0 for the preferred family; the first sort key.
    pub(crate) fn family_rank(&self, ip: IpAddr) -> u8 {
        let is_v6 = ip.is_ipv6();
        if self.prefer_ip6 && is_v6 || self.prefer_ip4 && !is_v6 {
            0
        } else {
            1
        }
    }

    pub fn with_default_roots(timeout: Duration) -> Self {
        Self::new(default_roots(), timeout)
    }

    /// For tests.
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Enables validation.
    pub fn with_trust_anchors(self, anchors: Vec<onetdns_dnssec::Ds>) -> Self {
        self.trust_anchors.store(std::sync::Arc::new(anchors));
        self
    }

    /// Automatic anchor updates swap anchors through this.
    pub fn anchors_handle(
        &self,
    ) -> std::sync::Arc<onetdns_core::SnapshotCell<Vec<onetdns_dnssec::Ds>>> {
        self.trust_anchors.clone()
    }

    pub fn with_dnssec_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Diagnostic only, not for production.
    pub fn with_dnssec_permissive(mut self, permissive: bool) -> Self {
        self.permissive = permissive;
        self
    }

    pub fn with_caps_for_id(mut self, on: bool) -> Self {
        self.caps_for_id = on;
        self
    }

    pub fn with_lowercase_outgoing(mut self, on: bool) -> Self {
        self.lowercase_outgoing = on;
        self
    }

    pub fn with_server_acl(mut self, deny: Vec<IpNet>, allow: Vec<IpNet>) -> Self {
        self.deny_servers = deny;
        self.allow_servers = allow;
        self
    }

    /// Checks the family and the address ranges.
    pub(crate) fn server_eligible(&self, ip: IpAddr) -> bool {
        self.family_allowed(ip) && self.is_queryable(ip)
    }

    /// The allow list first, then the deny list, then global routability. By default only global
    /// addresses: querying internal ones would let a crafted delegation use this server to probe
    /// the internal network (SSRF).
    pub(crate) fn is_queryable(&self, ip: IpAddr) -> bool {
        if self.allow_servers.iter().any(|n| n.contains(&ip)) {
            return true;
        }
        if self.deny_servers.iter().any(|n| n.contains(&ip)) {
            return false;
        }
        is_globally_routable(ip)
    }

    pub fn with_dnssec(self) -> Self {
        self.with_trust_anchors(onetdns_dnssec::anchor::root_trust_anchors())
    }

    /// 0 is ignored.
    pub fn with_recursion_limit(mut self, limit: u8) -> Self {
        if limit > 0 {
            self.max_referrals = limit as usize;
        }
        self
    }

    /// 0 is ignored.
    pub fn with_cname_limit(mut self, limit: u8) -> Self {
        if limit > 0 {
            self.max_cnames = limit as usize;
        }
        self
    }

    /// 0 is ignored.
    pub fn with_dname_limit(mut self, limit: u8) -> Self {
        if limit > 0 {
            self.max_dnames = limit as usize;
        }
        self
    }

    /// With anchors set and CD not honoured.
    pub(crate) fn validating(&self) -> bool {
        !self.trust_anchors.load().is_empty()
    }

    #[cfg(any(unix, test))]
    pub fn is_validating(&self) -> bool {
        self.validating()
    }

    /// Shared by nested resolutions.
    pub(crate) fn query_deadline(&self) -> Instant {
        onetdns_core::instant_after(Instant::now(), self.timeout)
    }

    pub fn with_ignore_cd(mut self, ignore: bool) -> Self {
        self.ignore_cd = ignore;
        self
    }
}

// The root servers of the IANA root hints, IPv4 first.
pub fn default_roots() -> Vec<SocketAddr> {
    [
        "198.41.0.4",
        "170.247.170.2",
        "192.33.4.12",
        "199.7.91.13",
        "192.203.230.10",
        "192.5.5.241",
        "192.112.36.4",
        "198.97.190.53",
        "192.36.148.17",
        "192.58.128.30",
        "193.0.14.129",
        "199.7.83.42",
        "202.12.27.33",
        "2001:503:ba3e::2:30",
        "2801:1b8:10::b",
        "2001:500:2::c",
        "2001:500:2d::d",
        "2001:500:a8::e",
        "2001:500:2f::f",
        "2001:500:12::d0d",
        "2001:500:1::53",
        "2001:7fe::53",
        "2001:503:c27::2:30",
        "2001:7fd::1",
        "2001:500:9f::42",
        "2001:dc3::35",
    ]
    .into_iter()
    .map(|ip| SocketAddr::new(ip.parse().expect("a root server address"), 53))
    .collect()
}

#[cfg(test)]
#[path = "../tests/unit/settings.rs"]
mod tests;
