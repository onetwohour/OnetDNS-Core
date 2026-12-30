use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_proto::RData;

use crate::testing::{
    a_answer, base, referral, spawn_cohosted_zones, spawn_server, COHOSTED_TARGET,
};

#[test]
/// Delegations with several name servers but glue for only some are common. Resolving the
/// remaining names first would turn each into a resolution from the root and exhaust the
/// budget. The glueless name servers point at a silent address, so resolving them first fails
/// this test.
fn a_referral_with_partial_glue_uses_what_it_has() {
    const PORT: u16 = 5406;
    /// Nothing listens here; a delegation to it spends the whole timeout.
    const BLACKHOLE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 40);

    spawn_server("127.0.0.38", PORT, move |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        let name = q.name.to_ascii_lower();
        if name.ends_with("slow.test") {
            m.authorities.push(Record::new(
                Name::from_str("slow.test").unwrap(),
                3600,
                RData::Ns(Name::from_str("ns.slow.test").unwrap()),
            ));
            m.additionals.push(Record::new(
                Name::from_str("ns.slow.test").unwrap(),
                3600,
                RData::A(BLACKHOLE),
            ));
            return m;
        }
        for ns in ["ns1.partial", "ns2.slow.test", "ns3.slow.test"] {
            m.authorities.push(Record::new(
                Name::from_str("partial").unwrap(),
                3600,
                RData::Ns(Name::from_str(ns).unwrap()),
            ));
        }
        m.additionals.push(Record::new(
            Name::from_str("ns1.partial").unwrap(),
            3600,
            RData::A(Ipv4Addr::new(127, 0, 0, 39)),
        ));
        m
    });

    spawn_server("127.0.0.39", PORT, move |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        m.header.authoritative = true;
        if q.name.to_ascii_lower() == "host.partial" && q.qtype == RecordType::A {
            m.answers.push(Record::new(
                Name::from_str("host.partial").unwrap(),
                3600,
                RData::A(Ipv4Addr::new(10, 0, 0, 38)),
            ));
        }
        m
    });

    let root_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 38)), PORT);
    let rec = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback();
    let resp = rec
        .resolve(&Name::from_str("host.partial").unwrap(), RecordType::A)
        .expect("받은 글루로 내려갈 수 있어야 합니다");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(
        resp.answers.iter().any(
            |record| matches!(&record.rdata, RData::A(ip) if *ip == Ipv4Addr::new(10, 0, 0, 38))
        ),
        "글루를 쥐고도 답하지 않는 네임서버를 풀러 갔습니다"
    );
}

#[test]
/// Minimization gets an empty answer without delegation at an empty non-terminal; treating it
/// as a path failure would make such names SERVFAIL wherever hardening is on.
fn harden_referral_path_allows_empty_non_terminals() {
    const PORT: u16 = 5408;

    spawn_server("127.0.0.83", PORT, |req| {
        let mut m = base(req);
        m.authorities.push(Record::new(
            Name::from_str("test").unwrap(),
            3600,
            RData::Ns(Name::from_str("ns.test").unwrap()),
        ));
        m.additionals.push(Record::new(
            Name::from_str("ns.test").unwrap(),
            3600,
            RData::A(Ipv4Addr::new(127, 0, 0, 84)),
        ));
        m
    });
    spawn_server("127.0.0.84", PORT, |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        let name = q.name.to_ascii_lower();
        m.header.authoritative = !name.ends_with("lame.test");
        if name == "host.ent.test" && q.qtype == RecordType::A {
            m.answers.push(Record::new(
                q.name.clone(),
                3600,
                RData::A(Ipv4Addr::new(10, 0, 0, 84)),
            ));
        }
        m
    });

    let root_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 83)), PORT);
    let recursor = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback()
        .with_harden_referral_path(true);
    let resp = recursor
        .resolve(&Name::from_str("host.ent.test").unwrap(), RecordType::A)
        .expect("빈 비단말 아래 이름은 풀려야 한다");
    assert!(resp
        .answers
        .iter()
        .any(|record| matches!(record.rdata, RData::A(ip) if ip == Ipv4Addr::new(10, 0, 0, 84))));
    assert!(
        recursor
            .resolve(&Name::from_str("host.lame.test").unwrap(), RecordType::A)
            .is_err(),
        "권한 없는 빈 답으로는 내려가지 않는다"
    );
}

#[test]
/// The turn cap adds the label count for minimization, so without counting delegations
/// separately a limit of 1 would still resolve a name delegated twice.
fn recursion_limit_bounds_followed_delegations() {
    const PORT: u16 = 5407;
    let root_server = spawn_server("127.0.0.80", PORT, |req| {
        referral(req, "test", "ns.test", Ipv4Addr::new(127, 0, 0, 81))
    });
    spawn_server("127.0.0.81", PORT, |req| {
        referral(req, "a.test", "ns.a.test", Ipv4Addr::new(127, 0, 0, 82))
    });
    spawn_server("127.0.0.82", PORT, |req| {
        a_answer(req, Ipv4Addr::new(10, 0, 0, 80))
    });

    let recursor = |limit| {
        Recursor::new(vec![root_server], Duration::from_secs(2))
            .with_port(PORT)
            .with_test_loopback()
            .with_recursion_limit(limit)
    };
    let name = Name::from_str("host.a.test").unwrap();
    assert!(
        recursor(2).resolve(&name, RecordType::A).is_ok(),
        "위임 두 번은 상한 2 안에 든다"
    );
    assert_eq!(
        recursor(1).resolve(&name, RecordType::A).err(),
        Some(RecurseError::TooManyReferrals),
        "상한 1로는 두 번째 위임을 따라가지 않는다"
    );
}

#[test]
/// The server answers from the child zone, so NS for a minimized query comes as an
/// authoritative answer, not a delegation. Missing the cut would take the current zone for the
/// parent, discard the negative answer carrying the child's SOA as irrelevant and return
/// SERVFAIL. Following it accepts the NXDOMAIN for the empty non-terminal and asks again with
/// the full name.
fn an_authoritative_ns_answer_is_followed_as_a_zone_cut() {
    const PORT: u16 = 5413;
    let (root, ds_queries) = spawn_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 50),
        Ipv4Addr::new(127, 0, 0, 51),
        PORT,
    );

    let rec = Recursor::new(vec![root], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback();
    let resp = rec
        .resolve(
            &Name::from_str("o-o.myaddr.l.parent.test").unwrap(),
            RecordType::A,
        )
        .expect("같은 서버가 맡은 자식 영역으로 내려가 답을 받아야 합니다");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(
        resp.answers
            .iter()
            .any(|record| matches!(&record.rdata, RData::A(ip) if *ip == COHOSTED_TARGET)),
        "최종 답을 얻지 못했습니다: {resp:?}"
    );
    assert_eq!(
        ds_queries.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "검증하지 않으면 DS를 따로 묻지 않는다"
    );
}

#[test]
/// The shared server answers NODATA for the child's apex with the child's SOA. That SOA is
/// below the current zone; refusing the answer failed every server and ended in SERVFAIL. The
/// cut it shows is followed, the name asked again from the child, and the answer keeps the
/// child's SOA, which gives the negative TTL.
fn nodata_at_a_hidden_child_apex_is_accepted_with_its_soa() {
    const PORT: u16 = 5428;
    let (root, _) = spawn_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 79),
        Ipv4Addr::new(127, 0, 0, 80),
        PORT,
    );
    let rec = Recursor::new(vec![root], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback();
    let resp = rec
        .resolve(&Name::from_str("l.parent.test").unwrap(), RecordType::AAAA)
        .expect("자식 영역의 NODATA를 받아야 합니다");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0, "{resp:?}");
    assert!(resp.answers.is_empty(), "{resp:?}");
    assert!(
        resp.authorities
            .iter()
            .any(|record| record.rtype == RecordType::SOA
                && record
                    .name
                    .eq_ignore_case(&Name::from_str("l.parent.test").unwrap())),
        "부정 TTL을 줄 자식의 SOA가 남아야 합니다: {resp:?}"
    );
}

#[test]
fn qname_minimization_hides_full_name() {
    const PORT: u16 = 5391;
    let com_ip = Ipv4Addr::new(127, 0, 0, 21);
    let auth_ip = Ipv4Addr::new(127, 0, 0, 22);
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    spawn_server("127.0.0.22", PORT, move |req| {
        a_answer(req, Ipv4Addr::new(5, 5, 5, 5))
    });

    spawn_server("127.0.0.21", PORT, move |req| {
        referral(req, "example.com", "ns.example.com", auth_ip)
    });

    let seen2 = seen.clone();
    spawn_server("127.0.0.20", PORT, move |req| {
        if let Some(q) = req.questions.first() {
            seen2.lock().unwrap().push(q.name.to_ascii_lower());
        }
        referral(req, "com", "ns.com", com_ip)
    });

    let rec = Recursor::new(
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 20)),
            PORT,
        )],
        Duration::from_secs(2),
    )
    .with_port(PORT)
    .with_test_loopback();

    let resp = rec
        .resolve(
            &Name::from_str("secret.www.example.com").unwrap(),
            RecordType::A,
        )
        .expect("해석 성공");
    assert_eq!(resp.answers.len(), 1);

    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty(), "루트가 적어도 한 번 질의받아야");
    for name in seen.iter() {
        assert_eq!(name, "com", "루트가 최소화된 이름만 봐야: {name}");
    }
}

#[test]
fn a_name_missing_above_the_one_asked_ends_only_a_strict_walk() {
    const PORT: u16 = 5464;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let root = spawn_server("127.0.0.232", PORT, move |req| {
        seen.lock()
            .unwrap()
            .push(req.questions[0].name.to_ascii_lower());
        let mut m = base(req);
        m.header.authoritative = true;
        m.header.rcode = ResponseCode::NXDomain.0;
        let soa = onetdns_proto::Soa {
            mname: Name::root(),
            rname: Name::root(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        };
        m.authorities
            .push(Record::new(Name::root(), 300, RData::soa(soa)));
        m
    });
    let question = onetdns_proto::Question {
        name: Name::from_str("www.gone.test").unwrap(),
        qtype: RecordType::A,
        qclass: DnsClass::IN,
    };

    for (strict, names) in [
        (true, &["test"][..]),
        (false, &["test", "www.gone.test"][..]),
    ] {
        let rec = Recursor::new(vec![root], Duration::from_secs(2))
            .with_port(PORT)
            .with_test_loopback()
            .with_qname_min_strict(strict);
        let resp = rec.resolve(&question.name, question.qtype).unwrap();
        assert_eq!(resp.header.rcode, ResponseCode::NXDomain.0, "{strict}");
        assert_eq!(std::mem::take(&mut *asked.lock().unwrap()), names);
        assert_eq!(
            resp.questions,
            [question.clone()],
            "{strict}: 답에 최소화한 질문이 남았습니다"
        );
    }
}

#[test]
fn parent_bailiwick_accepts_valid_sibling_glue() {
    const PORT: u16 = 5395;
    let root_ip = Ipv4Addr::new(127, 0, 0, 30);
    let com_ip = Ipv4Addr::new(127, 0, 0, 31);
    let auth_ip = Ipv4Addr::new(127, 0, 0, 32);

    spawn_server("127.0.0.32", PORT, move |req| {
        a_answer(req, Ipv4Addr::new(93, 184, 216, 34))
    });
    spawn_server("127.0.0.31", PORT, move |req| {
        referral(req, "example.com", "ns.example.com", auth_ip)
    });
    spawn_server("127.0.0.30", PORT, move |req| {
        referral(req, "com", "a.gtld.test", com_ip)
    });

    let rec = Recursor::new(
        vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)],
        Duration::from_secs(2),
    )
    .with_port(PORT)
    .with_test_loopback();
    let response = rec
        .resolve(&Name::from_str("www.example.com").unwrap(), RecordType::A)
        .expect("sibling glue를 사용해 해석 성공");
    assert!(response.answers.iter().any(
        |record| matches!(&record.rdata, RData::A(ip) if *ip == Ipv4Addr::new(93, 184, 216, 34))
    ));
}

#[test]
fn bailiwick_rejects_out_of_zone_glue() {
    const PORT: u16 = 5390;
    let com_ip = Ipv4Addr::new(127, 0, 0, 11);

    spawn_server("127.0.0.11", PORT, move |req| {
        let mut m = base(req);
        m.authorities.push(Record::new(
            Name::from_str("victim.com").unwrap(),
            172800,
            RData::Ns(Name::from_str("ns.evil.org").unwrap()),
        ));
        m.additionals.push(Record::new(
            Name::from_str("ns.evil.org").unwrap(),
            172800,
            RData::A(Ipv4Addr::new(127, 0, 0, 99)),
        ));
        m
    });

    spawn_server("127.0.0.10", PORT, move |req| {
        referral(req, "com", "ns.com", com_ip)
    });

    let rec = Recursor::new(
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10)),
            PORT,
        )],
        Duration::from_millis(500),
    )
    .with_port(PORT)
    .with_test_loopback();

    let r = rec.resolve(&Name::from_str("www.victim.com").unwrap(), RecordType::A);
    assert!(
        matches!(r, Err(RecurseError::NoReachableNs)),
        "존 밖 글루 거부 → NoReachableNs, got {r:?}"
    );
}

#[test]
fn malformed_authority_response_fails_over_to_next_server() {
    const PORT: u16 = 5401;
    let bad_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let good_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let bad_count = bad_hits.clone();
    let good_count = good_hits.clone();
    let bad = spawn_server("127.0.0.66", PORT, move |req| {
        bad_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut response = base(req);
        response.header.authoritative = true;
        response.answers.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            300,
            RData::A(Ipv4Addr::new(6, 6, 6, 6)),
        ));
        response
    });
    let good = spawn_server("127.0.0.67", PORT, move |req| {
        good_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        a_answer(req, Ipv4Addr::new(1, 2, 3, 4))
    });

    let rec = Recursor::new(vec![bad, good], Duration::from_millis(600))
        .with_port(PORT)
        .with_test_loopback();
    let response = rec
        .resolve(&Name::from_str("victim").unwrap(), RecordType::A)
        .expect("두 번째 권한 서버로 failover");
    assert!(response
        .answers
        .iter()
        .any(|record| matches!(&record.rdata, RData::A(ip) if *ip == Ipv4Addr::new(1, 2, 3, 4))));
    assert_eq!(bad_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(good_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn servfail_authority_ns_cannot_seed_delegation_cache() {
    const PORT: u16 = 5398;
    let root_ip = Ipv4Addr::new(127, 0, 0, 63);
    let attacker_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits = attacker_hits.clone();
    spawn_server("127.0.0.64", PORT, move |req| {
        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        a_answer(req, Ipv4Addr::new(6, 6, 6, 6))
    });
    spawn_server("127.0.0.63", PORT, move |req| {
        let mut response = referral(req, "test", "ns.test", Ipv4Addr::new(127, 0, 0, 64));
        response.header.rcode = ResponseCode::ServFail.0;
        response
    });

    let rec = Recursor::new(
        vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)],
        Duration::from_millis(300),
    )
    .with_port(PORT)
    .with_test_loopback();
    let result = rec.resolve(&Name::from_str("victim.test").unwrap(), RecordType::A);
    assert!(
        matches!(result, Err(RecurseError::NoReachableNs)),
        "SERVFAIL의 NS는 referral이 아니어야 함: {result:?}"
    );
    assert_eq!(
        attacker_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "공격자 NS로 질의하면 안 됨"
    );
    assert!(
        rec.deleg_cached(&Name::from_str("test").unwrap()).is_none(),
        "SERVFAIL referral은 위임 캐시에 들어가면 안 됨"
    );
}
