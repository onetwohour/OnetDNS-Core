use super::*;

#[test]
fn glue_goes_to_the_name_servers_that_it_names() {
    let names = |names: &[&str]| -> Vec<Name> {
        let names = names.iter().map(|name| Name::from_str(name));
        names.map(Result::unwrap).collect()
    };
    let glue = |name: &str, ttl, last| {
        let rdata = RData::A(std::net::Ipv4Addr::new(9, 9, 9, last));
        Record::new(Name::from_str(name).unwrap(), ttl, rdata)
    };
    let mut other_class = glue("late.zone.test", 1, 9);
    other_class.class = DnsClass(3);
    let mut resp = Message::default();
    resp.additionals = vec![
        glue("NS2.zone.TEST", 60, 2),
        glue("ns1.zone.test", 30, 1),
        glue("ns1.zone.test", 40, 2),
        glue("nobody.zone.test", 2, 3),
        glue("ns.elsewhere.test", 3, 4),
        other_class,
    ];
    let servers = names(&[
        "late.zone.test",
        "ns2.zone.test",
        "ns.elsewhere.test",
        "a.zone.test",
        "Ns1.zone.test",
        "LATE.zone.test",
    ]);
    let recursor = Recursor::new(vec![], Duration::from_secs(1));
    let zone = Name::from_str("zone.test").unwrap();
    let Glue {
        addrs,
        missing,
        ttl,
    } = recursor.glue_addrs(&resp, &servers, &zone);
    let at = |last| SocketAddr::from(([9, 9, 9, last], recursor.port));
    assert_eq!(addrs, [at(1), at(2)]);
    let wanted = names(&["late.zone.test", "ns.elsewhere.test", "a.zone.test"]);
    assert_eq!(missing, wanted, "받은 순서대로 한 번씩만 찾아야 합니다");
    assert_eq!(ttl, Some(30));
}
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::test_time::wait_until;
use onetdns_proto::Record;

use crate::infra::InfraKey;
use crate::keys::ZoneTrust;
use crate::reactor::children::MAX_NS_DEPTH;
use crate::testing::{
    a_answer, base, name_key, ns_addr_key, referral, soa, spawn_server, trusted, AMPLE,
};

fn addrs_cached(rec: &Recursor, name: &Name) -> Option<Vec<IpAddr>> {
    let kept = rec.ns_addr_cached(name, RecordType::A);
    kept.map(|(addrs, _)| addrs)
}

impl Recursor {
    pub(crate) fn deleg_cached(&self, zone: &Name) -> Option<Vec<SocketAddr>> {
        self.cached_delegation(&zone.canonical_key())
    }
}

#[test]
fn ns_addr_cache_reuses_until_expiry() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));

    let active = Name::from_str("ns1.azure-dns.net.").unwrap();
    rec.ns_addr_store(&active, RecordType::A, &[ip], 300);
    assert_eq!(addrs_cached(&rec, &active), Some(vec![ip]));
    assert!(rec.ns_addr_cached(&active, RecordType::AAAA).is_none());

    let key = ns_addr_key("stale.azure-dns.net.");
    rec.ns_addr_cache.lock(&key).put(
        key.clone(),
        NsAddrEntry {
            addrs: [ip].into(),
            lifetime: TtlLifetime::expired(),
        },
    );
    let stale = Name::from_str("stale.azure-dns.net.").unwrap();
    assert_eq!(addrs_cached(&rec, &stale), None);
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
    rec.ns_addr_store(&first, RecordType::A, &[first_ip], 300);
    rec.ns_addr_store(&second, RecordType::A, &[second_ip], 300);
    assert_eq!(addrs_cached(&rec, &first), Some(vec![first_ip]));
    assert_eq!(addrs_cached(&rec, &second), Some(vec![second_ip]));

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
    let addresses: Vec<Ipv4Addr> = (0..300).map(|n| Ipv4Addr::from(0x0909_0000 + n)).collect();
    let servers: Vec<SocketAddr> = addresses
        .iter()
        .map(|address| SocketAddr::new((*address).into(), 53))
        .collect();

    let ns = Name::from_str("ns.example").unwrap();
    rec.ns_addr_store(&ns, RecordType::A, &[addresses[0].into()], 0);
    rec.deleg_store(&zone, &servers, 0);
    assert!(addrs_cached(&rec, &ns).is_none());
    assert!(rec.deleg_cached(&zone).is_none());

    let mut reply = Message::default();
    let records = addresses.iter().map(|ip| RData::A(*ip));
    reply.answers = records
        .map(|address| Record::new(ns.clone(), 300, address))
        .collect();
    let (kept, _) = rec.own_addrs(&reply, &ns, RecordType::A);
    assert_eq!(kept.len(), MAX_TOTAL_QUERIES);
    rec.deleg_store(&zone, &servers, 300);
    assert_eq!(rec.deleg_cached(&zone).unwrap().len(), MAX_TOTAL_QUERIES);
}

#[test]
fn only_addresses_of_the_type_asked_for_are_taken() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let ns = Name::from_str("ns.example").unwrap();
    let v4 = Ipv4Addr::new(9, 9, 9, 9);
    let v6: Ipv6Addr = "2620:fe::fe".parse().unwrap();
    let mut reply = Message::default();
    reply.answers = [RData::A(v4), RData::Aaaa(v6)]
        .map(|address| Record::new(ns.clone(), 300, address))
        .into();
    for (rtype, address) in [
        (RecordType::A, IpAddr::V4(v4)),
        (RecordType::AAAA, IpAddr::V6(v6)),
    ] {
        assert_eq!(rec.own_addrs(&reply, &ns, rtype).0, [address]);
    }
}

#[test]
fn a_name_server_without_an_address_is_known_for_as_long_as_its_zone_says() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let ns = Name::from_str("ns.example").unwrap();
    let address = |ip: [u8; 4], ttl| Record::new(ns.clone(), ttl, RData::A(ip.into()));
    let (public, private) = ([9, 9, 9, 9], [10, 0, 0, 1]);
    let mut brief = soa("example");
    brief.ttl = 40;
    for (answers, authorities, expected) in [
        (
            vec![address(public, 60), address(private, 5)],
            vec![],
            Some(60),
        ),
        (vec![address(private, 50)], vec![soa("example")], Some(50)),
        (vec![], vec![soa("example")], Some(300)),
        (vec![], vec![brief], Some(40)),
        (vec![], vec![soa("elsewhere")], None),
        (vec![], vec![], None),
    ] {
        let mut reply = Message::default();
        (reply.answers, reply.authorities) = (answers, authorities);
        let (addrs, ttl) = rec.own_addrs(&reply, &ns, RecordType::A);
        assert_eq!(ttl, expected, "{reply:?}");
        assert_eq!(addrs.is_empty(), expected != Some(60));
    }
}

#[test]
fn recursive_ns_state_never_outlives_authoritative_ttl() {
    assert_eq!(std::mem::size_of::<TtlLifetime>(), 8);
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let zone = Name::from_str("example").unwrap();
    let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let ns = Name::from_str("ns.short.example").unwrap();
    let key = ns_addr_key("ns.short.example");

    rec.ns_addr_store(&ns, RecordType::A, &[address], 1);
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

    rec.ns_addr_store(&ns, RecordType::A, &[address], 86_400);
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

    rec.ns_addr_store(&ns, RecordType::A, &[address], u32::MAX);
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
    let start = |name: &Name, qtype| {
        let start = rec.cached_walk_start(name, qtype, false)?;
        Some((start.zone.to_ascii_lower(), start.servers))
    };
    let at_com = Some(("com".into(), com_srv.clone()));
    let at_microsoft = Some(("microsoft.com".into(), ms_srv));
    assert_eq!(start(&q, RecordType::A), at_microsoft);
    assert_eq!(start(&q, RecordType::DS), at_microsoft);
    assert_eq!(start(&ms, RecordType::DS), at_com);

    rec.deleg_evict(&ms);
    assert_eq!(start(&q, RecordType::A), at_com, "그 위의 위임은 남습니다");
    rec.deleg_evict(&com);
    assert_eq!(start(&q, RecordType::A), None);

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
fn a_server_found_again_is_kept_once() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let zone = Name::from_str("example").unwrap();
    let [a, b, c] = [1, 2, 3].map(|last| SocketAddr::from(([192, 0, 2, last], 53)));
    rec.deleg_store(&zone, &[b, a], 3600);
    rec.deleg_extend(&zone, &[c, b], 3600);
    assert_eq!(rec.deleg_cached(&zone), Some(vec![a, b, c]));
}

#[test]
fn server_caches_charge_what_they_keep() {
    let cap = 127;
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
        rec.ns_addr_store(
            &zone(index),
            RecordType::A,
            &addrs[..MAX_TOTAL_QUERIES],
            300,
        );
    }
    let last = zone(255);
    assert_eq!(
        rec.deleg_cached(&last).map(|servers| servers.len()),
        Some(MAX_TOTAL_QUERIES),
        "주소가 많은 위임을 잘라서 담지 않았습니다"
    );
    assert!(addrs_cached(&rec, &last).is_some());

    let name = zone(0).canonical_key().len();
    let held = |lens: &mut dyn Iterator<Item = usize>| lens.sum::<usize>();
    let delegations = held(&mut rec.deleg_cache.each().map(|shard| shard.len()));
    let addresses = held(&mut rec.ns_addr_cache.each().map(|shard| shard.len()));
    let kept = |size: usize| name + MAX_TOTAL_QUERIES * size;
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

    let [ns1, ns2, ns3] =
        ["ns1.test", "ns2.test", "ns3.test"].map(|name| Name::from_str(name).unwrap());
    rec.ns_addr_store(&ns1, RecordType::A, &[ip1], 300);
    rec.ns_addr_store(&ns2, RecordType::A, &[ip2], 300);
    assert_eq!(addrs_cached(&rec, &ns1), Some(vec![ip1]));
    rec.ns_addr_store(&ns3, RecordType::A, &[ip1], 300);
    assert!(addrs_cached(&rec, &ns2).is_none());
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

    let now = std::time::Instant::now();
    rec.infra_fail(ip1, &a, now);
    rec.infra_fail(ip1, &b, now);
    rec.infra_protocol_error(ip1, &a, now);
    rec.infra_fail(ip1, &c, now);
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
    rec.dnskey_store(key1.clone(), Default::default(), 300);
    rec.dnskey_store(key2.clone(), Default::default(), 300);
    assert!(rec.dnskey_cached(&key1).is_some());
    rec.dnskey_store(name_key("key3.test"), Default::default(), 300);
    assert!(rec.dnskey_cached(&key2).is_none());
    assert_eq!(
        rec.dnskey_cache.each().map(|map| map.len()).sum::<usize>(),
        2
    );

    let anchors = rec.trust_anchors.load_full();
    let learn = |zone: &str| {
        let zone = Name::from_str(zone).unwrap();
        rec.learn(&zone, trusted(ZoneTrust::Insecure, &anchors, 300));
    };
    let is_known = |zone: &str| rec.zone_trust(&name_key(zone), &anchors).is_some();
    learn("validated1.test");
    learn("validated2.test");
    assert!(is_known("validated1.test"));
    learn("validated3.test");
    assert!(!is_known("validated2.test"));
    assert_eq!(
        rec.validated_keys
            .each()
            .map(|map| map.len())
            .sum::<usize>(),
        2
    );
}

const GLUELESS_TARGET: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 58);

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
        let q = req.asked().clone();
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
        let q = req.asked().clone();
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
    let rec = Recursor::new(vec![root], AMPLE)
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
    let host = Name::from_str("host.target.test").unwrap();
    let mut answered = None;
    wait_until(
        "둘째 네임서버로 넘어가 답을 받아야 합니다",
        || {
            seen.lock().unwrap().clear();
            let rec = Recursor::new(vec![root], Duration::from_secs(3))
                .with_port(PORT)
                .with_test_loopback();
            let resp = rec.resolve(&host, RecordType::A).ok();
            answered = resp.map(|resp| (rec, resp));
            answered.is_some()
        },
    );
    let (rec, resp) = answered.unwrap();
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
fn name_server_addresses_are_asked_in_every_family_in_use() {
    const A: RecordType = RecordType::A;
    const AAAA: RecordType = RecordType::AAAA;
    let asked = |ip4, ip6, prefer_ip6, route| {
        let rec = Recursor::new(vec![], Duration::from_secs(1))
            .with_ip_family(ip4, ip6, Some(prefer_ip6))
            .with_test_ipv6_route(route);
        let names = ["ns1", "ns2"].map(|name| Name::from_str(name).unwrap());
        let mut lookups = NsLookups::of(names.into());
        let left = lookups.left(&rec);
        let asked: Vec<_> = std::iter::from_fn(|| lookups.next(&rec))
            .map(|(name, rtype)| (name.to_ascii_lower(), rtype))
            .collect();
        assert_eq!((left, lookups.left(&rec)), (asked.len(), 0));
        asked
    };
    let of_each = |rtype| ["ns1", "ns2"].map(|name| (name.to_string(), rtype));
    let both = |first, then| [of_each(first), of_each(then)].concat();
    assert_eq!(asked(true, true, false, true), both(A, AAAA));
    assert_eq!(asked(true, true, true, true), both(AAAA, A));
    assert_eq!(asked(true, true, true, false), of_each(A));
    assert_eq!(asked(false, true, false, true), of_each(AAAA));
    assert_eq!(asked(true, false, true, true), of_each(A));
}

#[test]
fn addresses_of_a_family_that_is_down_are_looked_up_last_and_none_is_left_out() {
    let rec = Recursor::new(vec![], Duration::from_secs(1))
        .with_ip_family(true, true, Some(false))
        .with_test_ipv6_route(true);
    let names = ["ns1", "ns2"].map(|name| Name::from_str(name).unwrap());
    let mut lookups = NsLookups::of(names.into());
    let mut next = || {
        let (name, rtype) = lookups.next(&rec)?;
        Some((name.to_ascii_lower(), rtype, lookups.left(&rec)))
    };
    let asked = |name: &str, rtype, left| Some((name.to_string(), rtype, left));
    assert_eq!(next(), asked("ns1", RecordType::A, 3));
    rec.network.family(false).avoid();
    assert_eq!(next(), asked("ns1", RecordType::AAAA, 2));
    assert_eq!(next(), asked("ns2", RecordType::AAAA, 1));
    assert_eq!(next(), asked("ns2", RecordType::A, 0));
    assert_eq!(next(), None);
}

#[test]
fn a_name_server_with_only_an_ipv6_address_is_found() {
    const PORT: u16 = 5444;
    let root = spawn_server("127.0.0.183", PORT, |req| {
        let q = req.asked();
        let asked = q.name.to_ascii_lower();
        let mut m = base(req);
        if asked.ends_with("target.test") {
            m.authorities.push(Record::new(
                Name::from_str("target.test").unwrap(),
                3600,
                RData::Ns(Name::from_str("ns.v6host.test").unwrap()),
            ));
            return m;
        }
        m.header.authoritative = true;
        if asked == "ns.v6host.test" && q.qtype == RecordType::AAAA {
            let ip = RData::Aaaa(Ipv6Addr::LOCALHOST);
            m.answers.push(Record::new(q.name.clone(), 3600, ip));
        }
        m
    });
    spawn_server("[::1]", PORT, |req| a_answer(req, GLUELESS_TARGET));
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_test_ipv6_route(true);
    let resp = rec
        .resolve(&Name::from_str("www.target.test").unwrap(), RecordType::A)
        .expect("IPv6 주소만 있는 네임서버를 찾지 못했습니다");
    assert!(has_glueless_target(&resp), "{resp:?}");
}

#[test]
fn the_names_of_one_referral_share_one_lookup_depth() {
    const PORT: u16 = 5442;
    const WITHOUT_ADDRESS: usize = MAX_NS_DEPTH + 1;
    let server = Ipv4Addr::new(127, 0, 0, 171);
    let root = spawn_server("127.0.0.170", PORT, move |req| {
        let q = req.asked().clone();
        let asked = q.name.to_ascii_lower();
        let mut m = base(req);
        if asked.ends_with("target.test") {
            let without = (0..WITHOUT_ADDRESS).map(|at| format!("ns{at}.a.test"));
            for ns in without.chain(["ns2.b.test".into()]) {
                m.authorities.push(Record::new(
                    Name::from_str("target.test").unwrap(),
                    3600,
                    RData::Ns(Name::from_str(&ns).unwrap()),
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
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback();
    let resp = rec
        .resolve(&Name::from_str("host.target.test").unwrap(), RecordType::A)
        .expect("주소 없는 이름들 뒤의 이름도 같은 깊이에서 풀어야 합니다");
    assert!(has_glueless_target(&resp), "{resp:?}");
}

#[test]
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
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor])
        .with_domain_insecure(vec![Name::from_str("target.test").unwrap()]);
    let resp = rec
        .resolve(&Name::from_str("host.target.test").unwrap(), RecordType::A)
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
        let question = req.asked();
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
        let question = req.asked();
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

    let rec = Recursor::new(vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)], AMPLE)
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
        addrs_cached(&rec, &Name::from_str("ns.example").unwrap()),
        Some(vec![IpAddr::V4(auth_ip)])
    );
    assert_eq!(
        attacker_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "NS side-query의 무관한 A로 연결하면 안 됨"
    );
}
