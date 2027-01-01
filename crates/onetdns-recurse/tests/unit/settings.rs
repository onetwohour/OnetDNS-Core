use super::*;
use std::net::Ipv4Addr;

use onetdns_proto::{RData, Record};

use crate::keys::ZoneTrust;
use crate::testing::{asking_order, trusted};

impl Recursor {
    pub(crate) fn with_test_ipv6_route(mut self, route: bool) -> Self {
        self.ipv6_route = Some(route);
        self
    }

    pub(crate) fn with_test_loopback(mut self) -> Self {
        self.allow_servers.push("127.0.0.0/8".parse().unwrap());
        self.allow_servers.push("::1/128".parse().unwrap());
        self
    }
}

fn held<K: std::hash::Hash + Eq, V>(cache: &Sharded<BoundedMap<K, V>>) -> usize {
    cache.each().map(|map| map.len()).sum()
}

fn entries<K: std::hash::Hash + Eq, V>(cache: &Sharded<BoundedMap<K, V>>) -> usize {
    cache.each().map(|map| map.cap()).sum()
}

#[test]
fn default_caches_fill_the_recursion_share_and_no_more() {
    let r = Recursor::new(Vec::new(), Duration::from_secs(1)).with_ns_cache_max(0);
    let zone_entries = entries(&r.ns_addr_cache)
        + entries(&r.deleg_cache)
        + entries(&r.dnskey_cache)
        + entries(&r.validated_keys);
    let held = entries(&r.infra) * (BoundedMap::<InfraKey, InfraStat>::ENTRY_BYTES + INFRA_KEY_MAX)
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
fn caches_of_a_configured_size_shrink_with_the_memory_left() {
    use onetdns_core::memory::{Budget, Share};
    const MAX: usize = 64;
    let wanted = MAX * (INFRA_ENTRY_BYTES + RTT_ENTRY_BYTES + 4 * ZONE_ENTRY_ALLOWANCE);
    let caches = |bytes: usize| {
        let budget = Arc::new(Budget::firm(bytes));
        let left = Leftover::of(budget.clone());
        let rec = Recursor::new(vec![], Duration::from_secs(1)).with_caches(MAX, &left);
        (rec, left, Share::new(budget))
    };
    for (bytes, whole) in [(wanted + 1, 1), (wanted, 0)] {
        let (_rec, left, _) = caches(bytes);
        assert_eq!(left.claim(1).room(1, 0, 0), whole);
    }

    let (rec, _, settings) = caches(wanted);
    let fill = || {
        for index in 0..4 * MAX as u32 {
            let ip = IpAddr::V4(Ipv4Addr::from(index));
            let zone = Name::from_str(&format!("z{index}.example")).unwrap();
            rec.infra_fail(ip, &zone, std::time::Instant::now());
            rec.record_rtt(ip, Duration::from_millis(1));
            rec.ns_addr_store(&zone, RecordType::A, &[ip], 300);
            rec.deleg_store(&zone, &[SocketAddr::new(ip, 53)], 300);
            rec.dnskey_store(zone.canonical_key(), Arc::default(), 300);
            rec.learn(&zone, trusted(ZoneTrust::Insecure, &Arc::default(), 300));
        }
        [
            held(&rec.infra),
            held(&rec.rtt),
            held(&rec.ns_addr_cache),
            held(&rec.deleg_cache),
            held(&rec.dnskey_cache),
            held(&rec.validated_keys),
        ]
    };
    assert_eq!(fill(), [MAX; 6]);
    assert!(settings.resize(0, wanted));
    assert_eq!(fill(), [0; 6]);
}

#[test]
fn ip_family_filter_and_prefer() {
    let v4: SocketAddr = "1.2.3.4:53".parse().unwrap();
    let v6: SocketAddr = "[2001:500:2f::f]:53".parse().unwrap();
    let servers = [v4, v6];
    let zone = Name::from_str("example").unwrap();

    let r = Recursor::new(vec![], Duration::from_millis(50)).with_ip_family(true, false, None);
    assert_eq!(asking_order(&r, &servers, &zone), vec![v4]);

    let r = Recursor::new(vec![], Duration::from_millis(50)).with_ip_family(false, true, None);
    assert_eq!(asking_order(&r, &servers, &zone), vec![v6]);

    let r = Recursor::new(vec![], Duration::from_millis(50)).with_ip_family(true, true, Some(true));
    assert_eq!(asking_order(&r, &servers, &zone).first(), Some(&v6));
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
    assert!(!plain.validates(false), "기본은 검증 비활성");
    let secure = Recursor::with_default_roots(Duration::from_secs(1)).with_dnssec();
    assert!(
        secure.validates(false),
        "with_dnssec → 루트 앵커로 검증 활성"
    );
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
    assert!(r.strict && r.validates(false), "strict + 검증 활성");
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
