use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

use onetdns_proto::{RData, Record};

use crate::testing::{
    a_answer, base, referral, soa, spawn_cohosted_zones, spawn_server, AMPLE, COHOSTED_TARGET,
};

#[test]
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
    let rec = Recursor::new(vec![root_server], AMPLE)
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
fn an_empty_non_terminal_is_passed_on_the_way_down() {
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
        m.header.authoritative = true;
        if q.name.to_ascii_lower() == "host.ent.test" && q.qtype == RecordType::A {
            m.answers.push(Record::new(
                q.name.clone(),
                3600,
                RData::A(Ipv4Addr::new(10, 0, 0, 84)),
            ));
        }
        m
    });

    let root_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 83)), PORT);
    let recursor = Recursor::new(vec![root_server], AMPLE)
        .with_port(PORT)
        .with_test_loopback();
    let resp = recursor
        .resolve(&Name::from_str("host.ent.test").unwrap(), RecordType::A)
        .expect("빈 비단말 아래 이름은 풀려야 한다");
    assert!(resp
        .answers
        .iter()
        .any(|record| matches!(record.rdata, RData::A(ip) if ip == Ipv4Addr::new(10, 0, 0, 84))));
}

#[test]
fn a_name_delegated_at_every_label_is_followed_to_its_zone() {
    const PORT: u16 = 5407;
    const ZONES: u8 = 32;
    let server = |zone: u8| Ipv4Addr::new(127, 0, 7, zone + 1);
    let zone_name = |zone: u8| {
        let labels: Vec<_> = (1..=zone).rev().map(|label| format!("d{label}")).collect();
        labels.join(".")
    };
    for zone in 0..ZONES {
        let child = zone_name(zone + 1);
        let ns = format!("ns.{child}");
        spawn_server(&server(zone).to_string(), PORT, move |req| {
            referral(req, &child, &ns, server(zone + 1))
        });
    }
    spawn_server(&server(ZONES).to_string(), PORT, |req| {
        a_answer(req, Ipv4Addr::new(10, 0, 0, 80))
    });
    let recursor = Recursor::new(vec![SocketAddr::new(server(0).into(), PORT)], AMPLE)
        .with_port(PORT)
        .with_test_loopback();
    let name = Name::from_str(&format!("host.{}", zone_name(ZONES))).unwrap();
    let found = recursor.resolve(&name, RecordType::A);
    assert!(
        found.is_ok_and(|message| !message.answers.is_empty()),
        "위임 {ZONES}번 뒤의 이름을 풀지 못했습니다"
    );
}

#[test]
fn a_delegation_is_kept_no_longer_than_its_names_or_its_glue() {
    const PORT: u16 = 5497;
    const SHORT: u32 = 60;
    let below = Ipv4Addr::new(127, 0, 0, 39);
    let root = spawn_server("127.0.0.38", PORT, move |req| {
        let asked = req.questions[0].name.to_ascii_lower();
        let zone = asked.rsplit('.').next().unwrap();
        let mut reply = referral(req, zone, &format!("ns.{zone}"), below);
        match zone {
            "names" => reply.authorities[0].ttl = SHORT,
            _ => reply.additionals[0].ttl = SHORT,
        }
        reply
    });
    spawn_server(&below.to_string(), PORT, |req| {
        a_answer(req, Ipv4Addr::new(10, 0, 0, 80))
    });
    let recursor = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback();
    for zone in ["names", "glue"] {
        let host = Name::from_str(&format!("host.{zone}")).unwrap();
        recursor.resolve(&host, RecordType::A).unwrap();
        let key = Name::from_str(zone).unwrap().canonical_key();
        let kept = recursor.deleg_cache.lock(&key);
        let lifetime = kept.peek(&key).unwrap().lifetime;
        let left = lifetime.remaining_secs(crate::ttl::cache_now_millis());
        assert!(left.is_some_and(|left| left <= SHORT), "{zone}: {left:?}");
    }
}

#[test]
fn an_authoritative_ns_answer_is_followed_as_a_zone_cut() {
    const PORT: u16 = 5413;
    let (root, ds_queries) = spawn_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 50),
        Ipv4Addr::new(127, 0, 0, 51),
        PORT,
    );

    let rec = Recursor::new(vec![root], AMPLE)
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
fn nodata_at_a_hidden_child_apex_is_accepted_with_its_soa() {
    const PORT: u16 = 5428;
    let (root, _) = spawn_cohosted_zones(
        Ipv4Addr::new(127, 0, 0, 79),
        Ipv4Addr::new(127, 0, 0, 80),
        PORT,
    );
    let rec = Recursor::new(vec![root], AMPLE)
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
fn an_answer_that_shows_its_zone_is_not_asked_for_again() {
    const PORT: u16 = 5493;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    let root = spawn_server("127.0.0.247", PORT, move |req| {
        let question = &req.questions[0];
        let is_final = question.qtype == RecordType::A;
        seen.lock().unwrap().push(question.name.num_labels());
        let mut m = base(req);
        m.header.authoritative = true;
        m.authorities = vec![soa(if is_final { "hidden.test" } else { "." })];
        m
    });
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback();
    let resp = rec.resolve(&Name::from_str("a.b.hidden.test").unwrap(), RecordType::A);
    let shown = &resp.unwrap().authorities[0].name;
    assert!(shown.eq_ignore_case(&Name::from_str("hidden.test").unwrap()));
    assert_eq!(*asked.lock().unwrap(), [1, 2, 3, 4]);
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
        AMPLE,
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
        let rec = Recursor::new(vec![root], AMPLE)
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

    let rec = Recursor::new(vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)], AMPLE)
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
        AMPLE,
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

    let rec = Recursor::new(vec![bad, good], AMPLE)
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

    let rec = Recursor::new(vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)], AMPLE)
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
