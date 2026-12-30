use super::*;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use onetdns_proto::Record;

use crate::infra::InfraKey;
use crate::keys::ZoneTrust;
use crate::testing::{a_answer, base, name_key, referral, spawn_server};
use crate::walk::WalkStart;

impl Recursor {
    fn ns_addr_cached(&self, key: &[u8]) -> Option<Vec<IpAddr>> {
        self.ns_addr_cached_with_ttl(key).map(|(addrs, _)| addrs)
    }

    /// Drops an expired entry on the way out.
    pub(crate) fn deleg_cached(&self, zone: &Name) -> Option<Vec<SocketAddr>> {
        let mut key = [0u8; 255];
        let key = zone.canonical_key_into(&mut key)?;
        let hash = self.deleg_cache.hash(key);
        let mut cache = self.deleg_cache.lock_hashed(hash);
        let now = cache_now_millis();
        match cache.get_hashed(hash, key) {
            Some(entry) if entry.lifetime.is_live(now) => Some(entry.servers.to_vec()),
            Some(_) => {
                cache.pop(key);
                None
            }
            None => None,
        }
    }
}

#[test]
fn ns_addr_cache_reuses_until_expiry() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

    let active = name_key("ns1.azure-dns.net.");
    rec.ns_addr_store(active.clone(), vec![ip], 300);
    assert_eq!(rec.ns_addr_cached(&active), Some(vec![ip]));

    {
        let key = name_key("stale.azure-dns.net.");
        rec.ns_addr_cache.lock(&key).put(
            key,
            NsAddrEntry {
                addrs: [ip].into(),
                lifetime: TtlLifetime::expired(),
            },
        );
    }
    let stale = name_key("stale.azure-dns.net.");
    assert_eq!(rec.ns_addr_cached(&stale), None);
    assert!(!rec.ns_addr_cache.lock(&stale).contains_key(&stale));
}

#[test]
fn recursive_cache_keys_preserve_raw_name_octets() {
    let first = Name::from_labels(vec![vec![0xff]]).unwrap();
    let second = Name::from_labels(vec![vec![0xfe]]).unwrap();
    assert_ne!(first.canonical_key(), second.canonical_key());
    assert_eq!(
        Name::from_str("WWW.example").unwrap().canonical_key(),
        Name::from_str("www.EXAMPLE").unwrap().canonical_key()
    );

    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let first_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let second_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    rec.ns_addr_store(first.canonical_key(), vec![first_ip], 300);
    rec.ns_addr_store(second.canonical_key(), vec![second_ip], 300);
    assert_eq!(
        rec.ns_addr_cached(&first.canonical_key()),
        Some(vec![first_ip])
    );
    assert_eq!(
        rec.ns_addr_cached(&second.canonical_key()),
        Some(vec![second_ip])
    );

    rec.deleg_store(&first, &[SocketAddr::new(first_ip, 53)], 300);
    rec.deleg_store(&second, &[SocketAddr::new(second_ip, 53)], 300);
    assert_eq!(
        rec.deleg_cached(&first),
        Some(vec![SocketAddr::new(first_ip, 53)])
    );
    assert_eq!(
        rec.deleg_cached(&second),
        Some(vec![SocketAddr::new(second_ip, 53)])
    );
    assert_ne!(
        InfraKey::new(first_ip, &first),
        InfraKey::new(first_ip, &second)
    );
}

#[test]
fn zero_ttl_ns_state_is_not_cached_and_large_entries_are_bounded() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let zone = Name::from_str("example").unwrap();
    let addresses: Vec<IpAddr> = (0..100)
        .map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)))
        .collect();
    let servers: Vec<SocketAddr> = addresses
        .iter()
        .map(|address| SocketAddr::new(*address, 53))
        .collect();

    let zero = name_key("ns.zero.example");
    rec.ns_addr_store(zero.clone(), addresses.clone(), 0);
    rec.deleg_store(&zone, &servers, 0);
    assert!(rec.ns_addr_cached(&zero).is_none());
    assert!(rec.deleg_cached(&zone).is_none());

    let large = name_key("ns.large.example");
    rec.ns_addr_store(large.clone(), addresses, 300);
    rec.deleg_store(&zone, &servers, 300);
    assert_eq!(
        rec.ns_addr_cached(&large).unwrap().len(),
        MAX_CACHED_NS_ADDRS
    );
    assert_eq!(rec.deleg_cached(&zone).unwrap().len(), MAX_CACHED_NS_ADDRS);
}

#[test]
fn recursive_ns_state_never_outlives_authoritative_ttl() {
    assert_eq!(std::mem::size_of::<TtlLifetime>(), 8);
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let zone = Name::from_str("example").unwrap();
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let key = name_key("ns.short.example");

    rec.ns_addr_store(key.clone(), vec![address], 1);
    rec.deleg_store(&zone, &[SocketAddr::new(address, 53)], 1);

    let ns_remaining = rec
        .ns_addr_cache
        .lock(&key)
        .peek(&key)
        .unwrap()
        .lifetime
        .remaining(cache_now_millis())
        .unwrap();
    let deleg_remaining = rec
        .deleg_cache
        .lock(&zone.canonical_key())
        .peek(&zone.canonical_key())
        .unwrap()
        .lifetime
        .remaining(cache_now_millis())
        .unwrap();
    assert!(ns_remaining <= Duration::from_secs(1), "{ns_remaining:?}");
    assert!(
        deleg_remaining <= Duration::from_secs(1),
        "{deleg_remaining:?}"
    );

    rec.ns_addr_store(key.clone(), vec![address], 86_400);
    rec.deleg_store(&zone, &[SocketAddr::new(address, 53)], 86_400);
    let ns_remaining = rec
        .ns_addr_cache
        .lock(&key)
        .peek(&key)
        .unwrap()
        .lifetime
        .remaining(cache_now_millis())
        .unwrap();
    let deleg_remaining = rec
        .deleg_cache
        .lock(&zone.canonical_key())
        .peek(&zone.canonical_key())
        .unwrap()
        .lifetime
        .remaining(cache_now_millis())
        .unwrap();
    assert!(
        ns_remaining > Duration::from_secs(3_600) && ns_remaining <= Duration::from_secs(86_400),
        "{ns_remaining:?}"
    );
    assert!(
        deleg_remaining > Duration::from_secs(3_600)
            && deleg_remaining <= Duration::from_secs(86_400),
        "{deleg_remaining:?}"
    );

    rec.ns_addr_store(key.clone(), vec![address], u32::MAX);
    let full_dns_ttl = rec
        .ns_addr_cache
        .lock(&key)
        .peek(&key)
        .unwrap()
        .lifetime
        .remaining(cache_now_millis())
        .unwrap()
        .as_secs();
    assert!(
        full_dns_ttl >= u64::from(u32::MAX) - 1,
        "전체 u32 TTL 범위를 미래 Instant 덧셈 없이 보존해야 함: {full_dns_ttl}"
    );
}

#[test]
fn delegation_cache_deepest_evict_and_expiry() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let com = Name::from_str("com").unwrap();
    let ms = Name::from_str("microsoft.com").unwrap();
    let com_srv = vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 5, 6, 30)),
        53,
    )];
    let ms_srv = vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(13, 107, 222, 41)),
        53,
    )];
    rec.deleg_store(&com, &com_srv, 3600);
    rec.deleg_store(&ms, &ms_srv, 3600);

    let q = Name::from_str("eu-mobile.events.data.microsoft.com").unwrap();
    let (zone, servers) = rec
        .deepest_cached_delegation(&q, RecordType::A)
        .expect("cached delegation");
    assert_eq!(zone.to_ascii_lower(), "microsoft.com");
    assert_eq!(servers, ms_srv);

    // The DS of a cut is asked of the parent, not of the servers the cut delegates to.
    let (zone, servers) = rec
        .deepest_cached_delegation(&ms, RecordType::DS)
        .expect("cached parent delegation");
    assert_eq!(zone.to_ascii_lower(), "com");
    assert_eq!(servers, com_srv);

    rec.deleg_evict_path(&q);
    assert!(rec.deepest_cached_delegation(&q, RecordType::A).is_none());

    let key = com.canonical_key();
    rec.deleg_cache.lock(&key).put(
        key,
        DelegationEntry {
            servers: com_srv.clone().into(),
            lifetime: TtlLifetime::expired(),
        },
    );
    assert!(rec.deleg_cached(&com).is_none());
}

#[test]
/// A referral or an address answer can carry a thousand addresses under a long name. The caches
/// keep a part of them and charge each entry what it holds.
fn server_caches_charge_what_they_keep() {
    let cap = 64;
    let budget = cap * usize::from(onetdns_forward::UPSTREAM_UDP_PAYLOAD);
    let rec = Recursor::new(vec![], Duration::from_secs(1)).with_ns_cache_max(cap);
    let addrs: Vec<IpAddr> = (0..1_000u32)
        .map(|host| IpAddr::V4(Ipv4Addr::from(host)))
        .collect();
    let servers: Vec<SocketAddr> = addrs
        .iter()
        .map(|addr| SocketAddr::new(*addr, 53))
        .collect();
    let label = "a".repeat(63);
    let zone = |index: usize| Name::from_str(&format!("z{index}.{label}.{label}.{label}")).unwrap();
    for index in 0..256 {
        rec.deleg_store(&zone(index), &servers, 300);
        rec.ns_addr_store(zone(index).canonical_key(), addrs.clone(), 300);
    }
    let last = zone(255);
    assert_eq!(
        rec.deleg_cached(&last).map(|servers| servers.len()),
        Some(MAX_CACHED_NS_ADDRS),
        "주소가 많은 위임을 잘라서 담지 않았습니다"
    );
    assert_eq!(
        rec.ns_addr_cached(&last.canonical_key())
            .map(|addrs| addrs.len()),
        Some(MAX_CACHED_NS_ADDRS),
        "주소가 많은 답을 잘라서 담지 않았습니다"
    );

    // Each entry holds at least its name and the addresses it keeps.
    let name = zone(0).canonical_key().len();
    let held = |lens: &mut dyn Iterator<Item = usize>| lens.sum::<usize>();
    let delegations = held(&mut rec.deleg_cache.each().map(|shard| shard.len()));
    let addresses = held(&mut rec.ns_addr_cache.each().map(|shard| shard.len()));
    let kept = |size: usize| name + MAX_CACHED_NS_ADDRS * size;
    assert!(
        delegations * kept(std::mem::size_of::<SocketAddr>()) <= budget,
        "위임이 예산을 넘게 남았습니다: {delegations}"
    );
    assert!(
        addresses * kept(std::mem::size_of::<IpAddr>()) <= budget,
        "서버 주소가 예산을 넘게 남았습니다: {addresses}"
    );
}

#[test]
fn recursive_state_caches_enforce_exact_lru_capacity() {
    let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let rec = Recursor::new(vec![], Duration::from_secs(1)).with_ns_cache_max(2);

    let ns1 = name_key("ns1.test");
    let ns2 = name_key("ns2.test");
    rec.ns_addr_store(ns1.clone(), vec![ip1], 300);
    rec.ns_addr_store(ns2.clone(), vec![ip2], 300);
    assert_eq!(rec.ns_addr_cached(&ns1), Some(vec![ip1]));
    rec.ns_addr_store(name_key("ns3.test"), vec![ip1], 300);
    assert!(rec.ns_addr_cached(&ns2).is_none());
    assert_eq!(
        rec.ns_addr_cache.each().map(|map| map.len()).sum::<usize>(),
        2
    );

    let a = Name::from_str("a.test").unwrap();
    let b = Name::from_str("b.test").unwrap();
    let c = Name::from_str("c.test").unwrap();
    let server = [SocketAddr::new(ip1, 53)];
    rec.deleg_store(&a, &server, 300);
    rec.deleg_store(&b, &server, 300);
    assert!(rec.deleg_cached(&a).is_some());
    rec.deleg_store(&c, &server, 300);
    assert!(rec.deleg_cached(&b).is_none());
    assert_eq!(
        rec.deleg_cache.each().map(|map| map.len()).sum::<usize>(),
        2
    );

    rec.infra_fail(ip1, &a);
    rec.infra_fail(ip1, &b);
    rec.infra_protocol_error(ip1, &a);
    rec.infra_fail(ip1, &c);
    let kept = |zone: &Name| {
        let key = InfraKey::new(ip1, zone);
        rec.infra.lock(&key).peek(&key).is_some()
    };
    assert!(kept(&a));
    assert!(!kept(&b));
    assert!(kept(&c));
    assert_eq!(rec.infra.each().map(|map| map.len()).sum::<usize>(), 2);

    let ip3 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
    rec.record_rtt(ip1, Duration::from_millis(10));
    rec.record_rtt(ip2, Duration::from_millis(10));
    rec.record_rtt(ip3, Duration::from_millis(10));
    assert!(rec.srtt(ip1).is_none());
    assert_eq!(rec.rtt.each().map(|map| map.len()).sum::<usize>(), 2);

    let key1 = name_key("key1.test");
    let key2 = name_key("key2.test");
    rec.dnskey_store(key1.clone(), vec![], vec![], 300);
    rec.dnskey_store(key2.clone(), vec![], vec![], 300);
    assert!(rec.dnskey_cached(&key1).is_some());
    rec.dnskey_store(name_key("key3.test"), vec![], vec![], 300);
    assert!(rec.dnskey_cached(&key2).is_none());
    assert_eq!(
        rec.dnskey_cache.each().map(|map| map.len()).sum::<usize>(),
        2
    );

    let anchors = rec.trust_anchors.load_full();
    let validated1 = name_key("validated1.test");
    let validated2 = name_key("validated2.test");
    rec.validated_keys_store(
        validated1.clone(),
        ZoneTrust::Secure(Vec::new().into()),
        anchors.clone(),
        300,
    );
    rec.validated_keys_store(
        validated2.clone(),
        ZoneTrust::Secure(Vec::new().into()),
        anchors.clone(),
        300,
    );
    assert!(rec.validated_keys_cached(&validated1, &anchors).is_some());
    rec.validated_keys_store(
        name_key("validated3.test"),
        ZoneTrust::Secure(Vec::new().into()),
        anchors.clone(),
        300,
    );
    assert!(rec.validated_keys_cached(&validated2, &anchors).is_none());
    assert_eq!(
        rec.validated_keys
            .each()
            .map(|map| map.len())
            .sum::<usize>(),
        2
    );
}

const GLUELESS_TARGET: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 58);

/// The root delegates target.test to ns1.a.test and ns2.b.test without glue, and each name
/// answers its own address authoritatively: one silent server, one answering. The root logs the
/// queries it receives by name and type. With `dead_first`, ns1.a.test is the silent one.
fn spawn_glueless_delegation(
    ips: [Ipv4Addr; 3],
    port: u16,
    dead_first: bool,
) -> (
    SocketAddr,
    std::sync::Arc<std::sync::Mutex<Vec<(String, RecordType)>>>,
) {
    let [root_ip, dead_ip, good_ip] = ips;
    let (first, second) = if dead_first {
        (dead_ip, good_ip)
    } else {
        (good_ip, dead_ip)
    };
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    spawn_server(&root_ip.to_string(), port, move |req| {
        let q = req.questions.first().unwrap().clone();
        let asked = q.name.to_ascii_lower();
        log.lock().unwrap().push((asked.clone(), q.qtype));
        let mut m = base(req);
        if asked.ends_with("target.test") {
            for ns in ["ns1.a.test", "ns2.b.test"] {
                m.authorities.push(Record::new(
                    Name::from_str("target.test").unwrap(),
                    3600,
                    RData::Ns(Name::from_str(ns).unwrap()),
                ));
            }
            return m;
        }
        m.header.authoritative = true;
        let address = match (asked.as_str(), q.qtype) {
            ("ns1.a.test", RecordType::A) => Some(first),
            ("ns2.b.test", RecordType::A) => Some(second),
            _ => None,
        };
        if let Some(ip) = address {
            m.answers.push(Record::new(q.name, 3600, RData::A(ip)));
        }
        m
    });
    let silent = onetdns_core::udp::bind(SocketAddr::new(IpAddr::V4(dead_ip), port)).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while silent.recv_from(&mut buf).is_ok() {}
    });
    spawn_server(&good_ip.to_string(), port, move |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        m.header.authoritative = true;
        if q.name.to_ascii_lower() == "host.target.test" && q.qtype == RecordType::A {
            m.answers
                .push(Record::new(q.name, 60, RData::A(GLUELESS_TARGET)));
        }
        m
    });
    (SocketAddr::new(IpAddr::V4(root_ip), port), seen)
}

fn has_glueless_target(resp: &Message) -> bool {
    resp.answers
        .iter()
        .any(|record| matches!(&record.rdata, RData::A(ip) if *ip == GLUELESS_TARGET))
}

#[test]
/// Resolving every name would let one slow server take the remaining time. When the first name
/// points at an answering server, the second must not be asked.
fn glueless_nameserver_lookup_stops_at_the_first_usable_address() {
    const PORT: u16 = 5417;
    let (root, seen) = spawn_glueless_delegation(
        [
            Ipv4Addr::new(127, 0, 0, 58),
            Ipv4Addr::new(127, 0, 0, 59),
            Ipv4Addr::new(127, 0, 0, 61),
        ],
        PORT,
        false,
    );
    let rec = Recursor::new(vec![root], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback();
    let resp = rec
        .resolve(&Name::from_str("host.target.test").unwrap(), RecordType::A)
        .expect("첫 네임서버로 답을 받아야 합니다");
    assert!(has_glueless_target(&resp), "{resp:?}");
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|(name, _)| name == "ns2.b.test"),
        "쓸 수 있는 주소가 있는데 다음 네임서버 이름까지 풀었습니다"
    );
}

#[test]
/// Time per server is divided including the names left; spending it all on the one address
/// would leave no time for the second name.
fn glueless_nameserver_lookup_resolves_the_next_name_when_the_first_is_dead() {
    const PORT: u16 = 5418;
    let (root, seen) = spawn_glueless_delegation(
        [
            Ipv4Addr::new(127, 0, 0, 68),
            Ipv4Addr::new(127, 0, 0, 69),
            Ipv4Addr::new(127, 0, 0, 72),
        ],
        PORT,
        true,
    );
    let rec = Recursor::new(vec![root], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback();
    let host = Name::from_str("host.target.test").unwrap();
    let resp = rec
        .resolve(&host, RecordType::A)
        .expect("둘째 네임서버로 넘어가 답을 받아야 합니다");
    assert!(has_glueless_target(&resp), "{resp:?}");
    assert_eq!(
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(name, qtype)| name == "ns2.b.test" && *qtype == RecordType::A)
            .count(),
        1
    );

    let asked = seen.lock().unwrap().len();
    let again = rec.resolve(&host, RecordType::A).unwrap();
    assert!(has_glueless_target(&again), "{again:?}");
    assert_eq!(
        seen.lock().unwrap().len(),
        asked,
        "답한 서버를 캐시한 위임에 더하지 않아 루트부터 다시 걸었습니다"
    );
}

#[test]
/// A name server's addresses are asked in each family in use, IPv6 only with a route for it.
fn name_server_addresses_are_asked_in_every_family_in_use() {
    const A: RecordType = RecordType::A;
    const AAAA: RecordType = RecordType::AAAA;
    let asked = |ip4, ip6, route| {
        Recursor::new(vec![], Duration::from_secs(1))
            .with_ip_family(ip4, ip6, None)
            .with_test_ipv6_route(route)
            .ns_address_types()
            .collect::<Vec<_>>()
    };
    assert_eq!(asked(true, true, true), [A, AAAA]);
    assert_eq!(asked(true, true, false), [A]);
    assert_eq!(asked(false, true, true), [AAAA]);
    assert_eq!(asked(true, false, true), [A]);
}

#[test]
/// The lookup limit is a depth: the names of one referral are looked up at the same depth, so a
/// name without an address does not use up the lookup of the next.
fn the_names_of_one_referral_share_one_lookup_depth() {
    const PORT: u16 = 5442;
    let server = Ipv4Addr::new(127, 0, 0, 171);
    let root = spawn_server("127.0.0.170", PORT, move |req| {
        let q = req.questions.first().unwrap().clone();
        let asked = q.name.to_ascii_lower();
        let mut m = base(req);
        if asked.ends_with("target.test") {
            for ns in ["ns1.a.test", "ns2.b.test"] {
                m.authorities.push(Record::new(
                    Name::from_str("target.test").unwrap(),
                    3600,
                    RData::Ns(Name::from_str(ns).unwrap()),
                ));
            }
            return m;
        }
        m.header.authoritative = true;
        if asked == "ns2.b.test" && q.qtype == RecordType::A {
            m.answers.push(Record::new(q.name, 3600, RData::A(server)));
        }
        m
    });
    spawn_server(&server.to_string(), PORT, |req| {
        a_answer(req, GLUELESS_TARGET)
    });
    let rec = Recursor::new(vec![root], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback()
        .with_ns_lookup_depth(1);
    let resp = rec
        .resolve(&Name::from_str("host.target.test").unwrap(), RecordType::A)
        .expect("주소 없는 첫 이름 뒤의 이름도 같은 깊이에서 풀어야 합니다");
    assert!(has_glueless_target(&resp), "{resp:?}");
}

#[test]
/// The address only picks a destination and the answer is validated through the chain, so
/// validating this lookup would only spend time fetching DNSKEYs. The walk here neither fetches
/// keys ahead nor validates its answer, so a DNSKEY query can only come from the address lookup.
fn glueless_nameserver_lookup_does_not_validate() {
    const PORT: u16 = 5419;
    let (root, seen) = spawn_glueless_delegation(
        [
            Ipv4Addr::new(127, 0, 0, 75),
            Ipv4Addr::new(127, 0, 0, 76),
            Ipv4Addr::new(127, 0, 0, 77),
        ],
        PORT,
        false,
    );
    let anchor = onetdns_dnssec::Ds {
        key_tag: 1,
        algorithm: 13,
        digest_type: 2,
        digest: vec![1; 32],
    };
    let rec = Recursor::new(vec![root], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let mut budget = rec.budget();
    let qname = Name::from_str("host.target.test").unwrap();
    let (resp, _) = rec
        .walk(
            &qname,
            RecordType::A,
            &mut budget,
            WalkStart::root(vec![root]),
            true,
            None,
        )
        .expect("주소를 풀어 내려가야 합니다");
    assert!(has_glueless_target(&resp), "{resp:?}");
    assert!(
        !seen
            .lock()
            .unwrap()
            .iter()
            .any(|(_, qtype)| matches!(*qtype, RecordType::DNSKEY | RecordType::DS)),
        "네임서버 주소를 푸는 해석이 검증하려고 키를 물었습니다: {:?}",
        seen.lock().unwrap()
    );
}

#[test]
/// The query may ask no more, which says nothing about the name server or the delegation.
fn a_lookup_out_of_queries_fails_as_such_and_keeps_the_cached_path() {
    let server: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let rec = Recursor::new(vec![server], Duration::from_secs(1)).with_test_loopback();
    let zone = Name::from_str("zone.test").unwrap();
    rec.deleg_store(&zone, &[server], 3600);
    let name = Name::from_str("ns.zone.test").unwrap();
    let mut budget = rec.budget();
    budget.queries = 0;
    assert_eq!(
        rec.resolve_ns_addrs(&[name], &mut budget).err(),
        Some(RecurseError::TooManyQueries)
    );
    assert!(rec.deleg_cached(&zone).is_some());
}

#[test]
fn ns_side_query_caches_only_reachable_answer_chain_addresses() {
    const PORT: u16 = 5403;
    let root_ip = Ipv4Addr::new(127, 0, 0, 70);
    let example_ip = Ipv4Addr::new(127, 0, 0, 71);
    let attacker_ip = Ipv4Addr::new(127, 0, 0, 73);
    let auth_ip = Ipv4Addr::new(127, 0, 0, 74);
    let attacker_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits = attacker_hits.clone();

    spawn_server("127.0.0.73", PORT, move |req| {
        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        a_answer(req, Ipv4Addr::new(6, 6, 6, 6))
    });
    spawn_server("127.0.0.74", PORT, move |req| {
        a_answer(req, Ipv4Addr::new(1, 2, 3, 4))
    });
    spawn_server("127.0.0.71", PORT, move |req| {
        let question = req.questions.first().unwrap();
        let mut response = base(req);
        response.header.authoritative = true;
        if question
            .name
            .eq_ignore_case(&Name::from_str("ns.example").unwrap())
        {
            response.answers.push(Record::new(
                question.name.clone(),
                300,
                RData::Cname(Name::from_str("real.example").unwrap()),
            ));
        } else {
            response
                .answers
                .push(Record::new(question.name.clone(), 300, RData::A(auth_ip)));
        }
        response.answers.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            3600,
            RData::A(attacker_ip),
        ));
        response
    });
    spawn_server("127.0.0.70", PORT, move |req| {
        let question = req.questions.first().unwrap();
        if question
            .name
            .eq_ignore_case(&Name::from_str("test").unwrap())
        {
            let mut response = base(req);
            response.header.authoritative = false;
            response.authorities.push(Record::new(
                Name::from_str("test").unwrap(),
                300,
                RData::Ns(Name::from_str("ns.example").unwrap()),
            ));
            response
        } else {
            referral(req, "example", "ns.example", example_ip)
        }
    });

    let rec = Recursor::new(
        vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)],
        Duration::from_secs(1),
    )
    .with_port(PORT)
    .with_test_loopback();
    let response = rec
        .resolve(&Name::from_str("victim.test").unwrap(), RecordType::A)
        .expect("glue 없는 NS를 안전하게 side-resolve");
    assert!(response
        .answers
        .iter()
        .any(|record| matches!(&record.rdata, RData::A(ip) if *ip == Ipv4Addr::new(1, 2, 3, 4))));
    assert_eq!(
        rec.ns_addr_cached(&name_key("ns.example")),
        Some(vec![IpAddr::V4(auth_ip)])
    );
    assert_eq!(
        attacker_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "NS side-query의 무관한 A로 연결하면 안 됨"
    );
}
