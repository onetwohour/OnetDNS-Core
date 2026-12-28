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

    #[cfg(test)]
    /// Stands in for the host's IPv6 route, which decides whether IPv6 name servers are used.
    pub(crate) fn with_test_ipv6_route(mut self, route: bool) -> Self {
        self.ipv6_route = Some(route);
        self
    }

    #[cfg(test)]
    /// Allows loopback upstreams; test only, never enabled in production.
    pub(crate) fn with_test_loopback(mut self) -> Self {
        self.allow_servers.push("127.0.0.0/8".parse().unwrap());
        self.allow_servers.push("::1/128".parse().unwrap());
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
        let now = Instant::now();
        now.checked_add(self.timeout).unwrap_or(now)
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
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use onetdns_proto::{RData, Record};

    fn entries<K: std::hash::Hash + Eq, V>(cache: &Sharded<BoundedMap<K, V>>) -> usize {
        cache.each().map(|map| map.cap()).sum()
    }

    #[test]
    fn default_caches_fill_the_recursion_share_and_no_more() {
        let r = Recursor::new(Vec::new(), Duration::from_secs(1));
        let zone_entries = entries(&r.ns_addr_cache)
            + entries(&r.deleg_cache)
            + entries(&r.dnskey_cache)
            + entries(&r.validated_keys);
        let held = entries(&r.infra)
            * (BoundedMap::<InfraKey, InfraStat>::ENTRY_BYTES + INFRA_KEY_MAX)
            + entries(&r.rtt) * BoundedMap::<IpAddr, u32>::ENTRY_BYTES
            + zone_entries * ZONE_ENTRY_ALLOWANCE;
        let share = Holder::RecursionCaches.bytes();
        assert!(
            held <= share,
            "재귀 캐시가 몫을 넘었습니다: {held} > {share}"
        );
        assert!(
            held > share - share / 100,
            "재귀 캐시가 몫을 다 쓰지 않습니다: {held} / {share}"
        );
    }

    #[test]
    fn ip_family_filter_and_prefer() {
        let v4: SocketAddr = "1.2.3.4:53".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        let servers = [v4, v6];
        let zone = Name::from_str("example").unwrap();

        let r = Recursor::new(vec![], Duration::from_millis(50)).with_ip_family(true, false, None);
        assert_eq!(r.order_by_infra(&servers, &zone), vec![v4]);

        let r = Recursor::new(vec![], Duration::from_millis(50)).with_ip_family(false, true, None);
        assert_eq!(r.order_by_infra(&servers, &zone), vec![v6]);

        let r =
            Recursor::new(vec![], Duration::from_millis(50)).with_ip_family(true, true, Some(true));
        assert_eq!(r.order_by_infra(&servers, &zone).first(), Some(&v6));
    }

    #[test]
    fn root_key_sentinel_rfc8509() {
        let r = Recursor::with_default_roots(Duration::from_millis(50)).with_dnssec();
        let mk = |qname: &str| {
            let mut m = Message::query(1, Name::from_str(qname).unwrap(), RecordType::A);
            m.header.authentic_data = true;
            m.answers.push(Record::new(
                Name::from_str(qname).unwrap(),
                60,
                RData::A(Ipv4Addr::new(1, 2, 3, 4)),
            ));
            m
        };
        let apply = |q: &str| {
            let mut m = mk(q);
            r.apply_sentinel(&Name::from_str(q).unwrap(), RecordType::A, &mut m);
            m
        };

        let m = apply("root-key-sentinel-is-ta-20326.example.com");
        assert_eq!(m.header.rcode, ResponseCode::NoError.0);
        assert!(!m.answers.is_empty());
        assert!(
            m.answers.iter().all(|record| record.ttl == 0),
            "앵커가 바뀌어도 캐시가 이전 판정을 돌려줍니다"
        );
        assert_eq!(apply("plain.example.com").answers[0].ttl, 60);

        assert_eq!(
            apply("root-key-sentinel-is-ta-00001.example.com")
                .header
                .rcode,
            ResponseCode::ServFail.0
        );

        assert_eq!(
            apply("root-key-sentinel-not-ta-20326.example.com")
                .header
                .rcode,
            ResponseCode::ServFail.0
        );

        assert_eq!(
            apply("root-key-sentinel-not-ta-00001.example.com")
                .header
                .rcode,
            ResponseCode::NoError.0
        );

        assert_eq!(
            apply("kskroll-sentinel-is-ta-00001.example.com")
                .header
                .rcode,
            ResponseCode::NoError.0,
            "초안의 라벨은 RFC 8509 센티널이 아니다"
        );
        assert_eq!(
            apply("root-key-sentinel-is-ta-1.example.com").header.rcode,
            ResponseCode::NoError.0,
            "key tag는 다섯 자리여야 한다"
        );

        let mut m = mk("root-key-sentinel-is-ta-00001.example.com");
        m.header.authentic_data = false;
        r.apply_sentinel(
            &Name::from_str("root-key-sentinel-is-ta-00001.example.com").unwrap(),
            RecordType::A,
            &mut m,
        );
        assert_eq!(m.header.rcode, ResponseCode::NoError.0);
    }

    #[test]
    fn domain_insecure_suffix_match() {
        let r = Recursor::new(vec![], Duration::from_millis(50))
            .with_domain_insecure(vec![Name::from_str("internal.example").unwrap()]);
        assert!(r.is_domain_insecure(&Name::from_str("host.internal.example").unwrap()));
        assert!(r.is_domain_insecure(&Name::from_str("internal.example").unwrap()));
        assert!(!r.is_domain_insecure(&Name::from_str("host.example").unwrap()));
    }

    #[test]
    fn with_dnssec_activates_validation() {
        let plain = Recursor::with_default_roots(Duration::from_secs(1));
        assert!(!plain.validating(), "기본은 검증 비활성");
        let secure = Recursor::with_default_roots(Duration::from_secs(1)).with_dnssec();
        assert!(secure.validating(), "with_dnssec → 루트 앵커로 검증 활성");
        assert_eq!(secure.trust_anchors.load()[0].key_tag, 20326);
    }

    #[test]
    fn ssrf_default_denies_internal_servers() {
        let r = Recursor::with_default_roots(Duration::from_secs(1));
        assert!(
            !r.is_queryable("169.254.169.254".parse().unwrap()),
            "클라우드 메타데이터 거부"
        );
        assert!(!r.is_queryable("127.0.0.1".parse().unwrap()), "루프백 거부");
        assert!(!r.is_queryable("10.0.0.5".parse().unwrap()), "사설 거부");
        assert!(!r.is_queryable("192.168.1.1".parse().unwrap()), "사설 거부");
        assert!(!r.is_queryable("::1".parse().unwrap()), "v6 루프백 거부");
        assert!(!r.is_queryable("fd00::1".parse().unwrap()), "v6 ULA 거부");

        assert!(
            !r.is_queryable("::ffff:127.0.0.1".parse().unwrap()),
            "IPv4-mapped 루프백 거부"
        );
        assert!(
            !r.is_queryable("64:ff9b::7f00:1".parse().unwrap()),
            "NAT64 well-known 루프백 거부"
        );
        assert!(
            !r.is_queryable("64:ff9b::a00:1".parse().unwrap()),
            "NAT64 사설 거부"
        );
        assert!(
            !r.is_queryable("64:ff9b:1::a9fe:a9fe".parse().unwrap()),
            "NAT64 local-use 메타데이터 거부"
        );
        assert!(
            !r.is_queryable("2002:7f00:1::".parse().unwrap()),
            "6to4 루프백 거부"
        );
        assert!(
            !r.is_queryable("2002:a00:1::".parse().unwrap()),
            "6to4 사설 거부"
        );
        assert!(
            !r.is_queryable("::127.0.0.1".parse().unwrap()),
            "IPv4-compatible 루프백 거부"
        );
        assert!(
            !r.is_queryable("fec0::1".parse().unwrap()),
            "deprecated site-local 거부"
        );

        assert!(
            r.is_queryable("64:ff9b::808:808".parse().unwrap()),
            "NAT64로 매핑된 전역 8.8.8.8 허용"
        );
        assert!(
            r.is_queryable("2002:808:808::".parse().unwrap()),
            "6to4로 매핑된 전역 8.8.8.8 허용"
        );

        let alternate_port = Recursor::with_default_roots(Duration::from_secs(1)).with_port(5353);
        assert!(
            !alternate_port.is_queryable("127.0.0.1".parse().unwrap()),
            "권한 포트 변경이 루프백/SSRF ACL을 암묵적으로 해제하면 안 됨"
        );

        assert!(r.is_queryable("8.8.8.8".parse().unwrap()), "전역 허용");
        assert!(
            r.is_queryable("2001:4860:4860::8888".parse().unwrap()),
            "전역 v6 허용"
        );

        let r2 = r.with_server_acl(vec![], vec!["10.0.0.0/8".parse().unwrap()]);
        assert!(
            r2.is_queryable("10.0.0.5".parse().unwrap()),
            "allow 명시 → 사설 허용"
        );

        let r3 = Recursor::with_default_roots(Duration::from_secs(1))
            .with_server_acl(vec!["8.8.8.0/24".parse().unwrap()], vec![]);
        assert!(
            !r3.is_queryable("8.8.8.8".parse().unwrap()),
            "deny 명시 → 전역도 거부"
        );
    }

    #[test]
    fn dnssec_strict_flag_plumbs() {
        let r = Recursor::with_default_roots(Duration::from_secs(1));
        assert!(!r.strict, "기본은 fail-closed 비활성(보수적)");
        let r = r.with_dnssec().with_dnssec_strict(true);
        assert!(r.strict && r.validating(), "strict + 검증 활성");
    }

    #[test]
    fn caps_for_id_is_enabled_by_default_and_can_be_disabled() {
        assert!(Recursor::new(vec![], Duration::from_secs(1)).caps_for_id);
        assert!(
            !Recursor::new(vec![], Duration::from_secs(1))
                .with_caps_for_id(false)
                .caps_for_id
        );
    }

    #[test]
    fn with_recursion_limit_overrides_default() {
        let r = Recursor::with_default_roots(Duration::from_secs(1));
        assert_eq!(r.max_referrals, 16, "기본 위임 추적 상한");
        let r = r.with_recursion_limit(4);
        assert_eq!(r.max_referrals, 4);

        let r = Recursor::with_default_roots(Duration::from_secs(1)).with_recursion_limit(0);
        assert_eq!(r.max_referrals, 16);
    }
}
