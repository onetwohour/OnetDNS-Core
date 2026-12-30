use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use onetdns_proto::{Edns, RData, Record};

use crate::testing::{a_answer, base, dnskey_rec, ecdsa_key, referral, rrsig_rec, spawn_server};

#[test]
/// Finishing a resolution that found no free socket would need sockets too.
fn a_resolution_short_of_sockets_is_not_finished_in_the_background() {
    let passed = Instant::now();
    assert!(unfinished(&Err(RecurseError::NoResponse), passed));
    assert!(
        !unfinished(&Err(RecurseError::Busy), passed),
        "소켓이 없어 실패한 해석을 뒤에서 마저 풀려고 했습니다"
    );
}

#[test]
fn honor_cd_scope_restores_after_request_isolation_unwind() {
    HONOR_CD.with(|state| state.set(false));
    let result = onetdns_core::isolation::catch_request(|| {
        with_honor_cd(true, || {
            assert!(honor_cd_active());
            panic!("injected request panic");
        });
    });
    assert!(result.is_err());
    assert!(!honor_cd_active());
}

#[test]
fn honor_cd_scope_restores_nested_parent() {
    HONOR_CD.with(|state| state.set(false));
    with_honor_cd(true, || {
        assert!(honor_cd_active());
        with_honor_cd(false, || assert!(!honor_cd_active()));
        assert!(honor_cd_active());
    });
    assert!(!honor_cd_active());
}

#[test]
fn endless_delegation_chain_is_bounded_by_total_query_budget() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();

    const PORT: u16 = 15987;
    let addr = spawn_server("127.0.0.40", PORT, move |req| {
        let n = counter.fetch_add(1, Ordering::Relaxed);
        let mut m = base(req);
        m.header.authoritative = false;
        if let Some(q) = req.questions.first() {
            m.authorities.push(Record::new(
                q.name.clone(),
                172800,
                RData::Ns(Name::from_str(&format!("ns{n}.chain.test.")).unwrap()),
            ));
        }
        m
    });

    let rec = Recursor::new(vec![addr], Duration::from_secs(5)).with_test_loopback();
    let name = Name::from_str("a.b.c.d.e.f.g.deep.test.").unwrap();

    let mut per_query = Vec::new();
    for _ in 0..3 {
        let before = seen.load(Ordering::Relaxed);
        assert!(
            rec.resolve(&name, RecordType::A).is_err(),
            "끝없는 위임이 성공으로 끝나면 안 된다"
        );
        per_query.push(seen.load(Ordering::Relaxed) - before);
    }
    let total = per_query.iter().copied().max().unwrap();

    assert!(total > 1, "공격 형태가 재현되지 않았다(발신 {total}회)");
    assert!(
        total <= MAX_TOTAL_QUERIES,
        "총 발신 질의 예산({MAX_TOTAL_QUERIES})을 넘겼다: {total}회"
    );
}

#[test]
/// The root ignores only the first query. The client gets a failure, but the background run
/// caches the child delegation, so the next query does not walk from the root.
fn an_unanswered_resolution_is_finished_in_the_background() {
    const PORT: u16 = 5421;
    let root_ip = Ipv4Addr::new(127, 0, 0, 86);
    let child_ip = Ipv4Addr::new(127, 0, 0, 87);
    let root_sock = onetdns_core::udp::bind(SocketAddr::new(IpAddr::V4(root_ip), PORT)).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut first = true;
        while let Ok((n, from)) = root_sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            if std::mem::take(&mut first) {
                continue;
            }
            let asked = req.questions.first().unwrap().name.to_ascii_lower();
            let resp = if asked.ends_with("bg.test") {
                referral(&req, "bg.test", "ns.bg.test", child_ip)
            } else {
                let mut m = base(&req);
                m.header.authoritative = true;
                m
            };
            let _ = root_sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    spawn_server(&child_ip.to_string(), PORT, move |req| {
        a_answer(req, Ipv4Addr::new(192, 0, 2, 86))
    });

    let rec = Arc::new(
        Recursor::new(
            vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)],
            Duration::from_millis(500),
        )
        .with_port(PORT)
        .with_test_loopback(),
    );
    let qname = Name::from_str("host.bg.test").unwrap();
    assert!(
        rec.resolve_with_ns_cd(&qname, RecordType::A, false)
            .is_err(),
        "루트가 첫 질의에 답하지 않았으니 이 해석은 실패해야 합니다"
    );

    let zone = Name::from_str("bg.test").unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while rec.deleg_cached(&zone).is_none() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        rec.deleg_cached(&zone).is_some(),
        "뒤에서 마저 돌린 해석이 위임을 캐시에 남기지 않았습니다"
    );
}

#[test]
/// Without DO upstream the signatures never arrive, and a validating stub behind this server,
/// or a forwarder validating through it, has nothing to check. The fake authority here adds
/// signatures only when DO is set, so the test can tell whether this server sets it. The
/// recursor has no trust anchor: it passes signatures on without validating.
#[expect(clippy::too_many_lines)]
fn a_non_validating_recursor_still_carries_signatures_for_do_clients() {
    const PORT: u16 = 5404;
    let (sk_root, k_root) = ecdsa_key(21);
    let (sk_zone, k_zone) = ecdsa_key(22);

    let zone_owner = Name::from_str("signed").unwrap();
    let zone_ds = onetdns_dnssec::Ds::from_dnskey(&k_zone, &zone_owner, 2).unwrap();
    let zone_ds_rec = Record::new(zone_owner, 3600, RData::Unknown(43, zone_ds.rdata_bytes()));

    fn asked_for_dnssec(request: &Message) -> bool {
        request
            .opt()
            .and_then(Edns::from_record)
            .is_some_and(|edns| edns.dnssec_ok)
    }

    {
        let (sk, k) = (sk_root.clone(), k_root.clone());
        let ds_rec = zone_ds_rec.clone();
        spawn_server("127.0.0.34", PORT, move |req| {
            let q = req.questions.first().unwrap().clone();
            let signed = asked_for_dnssec(req);
            let mut m = base(req);
            if q.qtype == RecordType::DNSKEY && q.name.is_root() {
                m.header.authoritative = true;
                let dk = dnskey_rec(".", &k);
                if signed {
                    let sig = rrsig_rec(&sk, &k, ".", RecordType::DNSKEY.0, &[dk.clone()]);
                    m.answers.push(dk);
                    m.answers.push(sig);
                } else {
                    m.answers.push(dk);
                }
            } else {
                m.authorities.push(Record::new(
                    Name::from_str("signed").unwrap(),
                    3600,
                    RData::Ns(Name::from_str("ns.signed").unwrap()),
                ));
                if signed {
                    m.authorities.push(ds_rec.clone());
                    m.authorities.push(rrsig_rec(
                        &sk,
                        &k,
                        ".",
                        RecordType::DS.0,
                        &[ds_rec.clone()],
                    ));
                }
                m.additionals.push(Record::new(
                    Name::from_str("ns.signed").unwrap(),
                    3600,
                    RData::A(Ipv4Addr::new(127, 0, 0, 35)),
                ));
            }
            m
        });
    }

    {
        let (sk, k) = (sk_zone.clone(), k_zone.clone());
        spawn_server("127.0.0.35", PORT, move |req| {
            let q = req.questions.first().unwrap().clone();
            let signed = asked_for_dnssec(req);
            let mut m = base(req);
            m.header.authoritative = true;
            if q.qtype == RecordType::DNSKEY && q.name.to_ascii_lower() == "signed" {
                let dk = dnskey_rec("signed", &k);
                if signed {
                    let sig = rrsig_rec(&sk, &k, "signed", RecordType::DNSKEY.0, &[dk.clone()]);
                    m.answers.push(dk);
                    m.answers.push(sig);
                } else {
                    m.answers.push(dk);
                }
            } else if q.name.to_ascii_lower() == "www.signed" && q.qtype == RecordType::A {
                let a = Record::new(
                    Name::from_str("www.signed").unwrap(),
                    3600,
                    RData::A(Ipv4Addr::new(10, 0, 0, 21)),
                );
                if signed {
                    let sig = rrsig_rec(&sk, &k, "signed", RecordType::A.0, &[a.clone()]);
                    m.answers.push(a);
                    m.answers.push(sig);
                } else {
                    m.answers.push(a);
                }
            }
            m
        });
    }

    let root_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 34)), PORT);
    let rec = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback();
    assert!(
        !rec.is_validating(),
        "이 테스트는 검증하지 않는 리졸버를 전제로 합니다"
    );

    let resp = rec
        .resolve(&Name::from_str("www.signed").unwrap(), RecordType::A)
        .expect("해석 성공");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(
        resp.answers.iter().any(
            |record| matches!(&record.rdata, RData::A(ip) if *ip == Ipv4Addr::new(10, 0, 0, 21))
        ),
        "답 자체가 없습니다"
    );
    assert!(
        resp.answers
            .iter()
            .any(|record| record.rtype == RecordType::RRSIG),
        "검증하지 않는다는 이유로 업스트림에 DO를 설정하지 않아 서명을 받아 오지 못했습니다"
    );
    assert!(
        !resp.header.authentic_data,
        "검증하지 않았으므로 AD를 설정하면 안 됩니다"
    );
}

#[test]
fn a_timeout_past_what_the_clock_holds_still_resolves() {
    let address = Ipv4Addr::new(192, 0, 2, 7);
    let root = spawn_server("127.0.0.1", 0, move |req| a_answer(req, address));
    let rec = Recursor::new(vec![root], Duration::MAX).with_test_loopback();
    let resp = rec
        .resolve(&Name::from_str("example.").unwrap(), RecordType::A)
        .expect("시계가 담지 못하는 시간 제한으로는 답을 받지 못했습니다");
    assert!(matches!(resp.answers[0].rdata, RData::A(ip) if ip == address));
}

#[test]
fn iterative_walk_root_tld_auth() {
    const PORT: u16 = 5388;
    let root_ip = Ipv4Addr::new(127, 0, 0, 1);
    let com_ip = Ipv4Addr::new(127, 0, 0, 2);
    let auth_ip = Ipv4Addr::new(127, 0, 0, 3);

    spawn_server("127.0.0.3", PORT, move |req| {
        a_answer(req, Ipv4Addr::new(93, 184, 216, 34))
    });

    spawn_server("127.0.0.2", PORT, move |req| {
        referral(req, "example.com", "ns.example.com", auth_ip)
    });

    spawn_server("127.0.0.1", PORT, move |req| {
        referral(req, "com", "ns.com", com_ip)
    });

    let rec = Recursor::new(
        vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)],
        Duration::from_secs(2),
    )
    .with_port(PORT)
    .with_test_loopback();

    let resp = rec
        .resolve(&Name::from_str("www.example.com").unwrap(), RecordType::A)
        .expect("해석 성공");
    assert_eq!(resp.answers.len(), 1);
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(93, 184, 216, 34)),
        other => panic!("A 레코드를 예상했지만 실제 값은 {other:?}입니다"),
    }
}

#[test]
fn non_validating_recursor_strips_upstream_ad_bit() {
    const PORT: u16 = 5399;
    let root_ip = Ipv4Addr::new(127, 0, 0, 1);
    let com_ip = Ipv4Addr::new(127, 0, 0, 2);
    let auth_ip = Ipv4Addr::new(127, 0, 0, 3);

    spawn_server("127.0.0.3", PORT, move |req| {
        let mut m = a_answer(req, Ipv4Addr::new(6, 6, 6, 6));
        m.header.authentic_data = true;
        m
    });
    spawn_server("127.0.0.2", PORT, move |req| {
        referral(req, "example.com", "ns.example.com", auth_ip)
    });
    spawn_server("127.0.0.1", PORT, move |req| {
        referral(req, "com", "ns.com", com_ip)
    });

    let rec = Recursor::new(
        vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)],
        Duration::from_secs(2),
    )
    .with_port(PORT)
    .with_test_loopback();

    let resp = rec
        .resolve(&Name::from_str("www.example.com").unwrap(), RecordType::A)
        .expect("해석 성공");
    assert_eq!(resp.answers.len(), 1);
    assert!(
        !resp.header.authentic_data,
        "비검증 recursor는 업스트림 AD=1을 제거해야 함"
    );
}

#[test]
fn resolve_with_ns_collects_delegation() {
    const PORT: u16 = 5393;
    let root_ip = Ipv4Addr::new(127, 0, 0, 1);
    let com_ip = Ipv4Addr::new(127, 0, 0, 2);
    let auth_ip = Ipv4Addr::new(127, 0, 0, 3);
    spawn_server("127.0.0.3", PORT, move |req| {
        a_answer(req, Ipv4Addr::new(93, 184, 216, 34))
    });
    spawn_server("127.0.0.2", PORT, move |req| {
        referral(req, "example.com", "ns.example.com", auth_ip)
    });
    spawn_server("127.0.0.1", PORT, move |req| {
        referral(req, "com", "ns.com", com_ip)
    });

    let rec = Recursor::new(
        vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)],
        Duration::from_secs(2),
    )
    .with_port(PORT)
    .with_test_loopback();

    let (resp, ns) = rec
        .resolve_with_ns(&Name::from_str("www.example.com").unwrap(), RecordType::A)
        .expect("해석 성공");
    assert_eq!(resp.answers.len(), 1);
    let names: Vec<String> = ns.names.iter().map(|n| n.to_ascii_lower()).collect();
    assert!(
        names.iter().any(|n| n == "ns.com"),
        "NS 이름에 ns.com: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "ns.example.com"),
        "NS 이름에 ns.example.com: {names:?}"
    );
    assert!(
        ns.ips.contains(&IpAddr::V4(com_ip)),
        "NS IP에 com 글루: {:?}",
        ns.ips
    );
    assert!(
        ns.ips.contains(&IpAddr::V4(auth_ip)),
        "NS IP에 auth 글루: {:?}",
        ns.ips
    );
}

#[cfg(unix)]
fn lane_completion(
    rec: &Recursor,
    qname: &Name,
    qtype: RecordType,
) -> Option<crate::reactor::Completion> {
    use crate::reactor::{Reactor, SubmitOutcome};
    use onetdns_core::poll::Poller;
    let poller = Poller::new().unwrap();
    let mut lane = Reactor::new(&poller);
    assert!(matches!(
        lane.submit(rec, qname.clone(), qtype, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    lane.run(rec).pop()
}

/// What the event-driven lane answers; it must agree with the sync path.
#[cfg(unix)]
fn lane_answer(rec: &Recursor, qname: &Name, qtype: RecordType) -> Message {
    match lane_completion(rec, qname, qtype) {
        Some(crate::reactor::Completion::Answer(_, msg)) => msg,
        _ => panic!("레인이 {} 에 답하지 않았습니다", qname.to_ascii_lower()),
    }
}

/// The sync path's answer, after checking that the lane gives the same one.
fn answer(rec: &Recursor, qname: &str, qtype: RecordType) -> Message {
    let qname = Name::from_str(qname).unwrap();
    let sync = rec.resolve(&qname, qtype).expect("해석 성공");
    #[cfg(unix)]
    {
        let lane = lane_answer(rec, &qname, qtype);
        assert_eq!(
            (lane.header.rcode, lane.header.authentic_data),
            (sync.header.rcode, sync.header.authentic_data),
            "{qname:?}: 레인과 동기 경로의 판정이 다릅니다"
        );
        assert_eq!(
            canonical(&lane.answers),
            canonical(&sync.answers),
            "{qname:?}: 답이 다릅니다"
        );
        assert_eq!(
            canonical(&lane.authorities),
            canonical(&sync.authorities),
            "{qname:?}: 권한 구획이 다릅니다"
        );
    }
    sync
}

/// Each query mixes the case of its name, and the case comes back in the records.
#[cfg(unix)]
fn canonical(section: &[Record]) -> Vec<(String, RecordType, Vec<u8>)> {
    section
        .iter()
        .map(|record| {
            (
                record.name.to_ascii_lower(),
                record.rtype,
                record.rdata.canonical(),
            )
        })
        .collect()
}

#[test]
/// NXDOMAIN after a CNAME speaks for the name the chain ends at, so the chain stays in the answer.
/// `alias.test` is answered as if `www.test` lay in another zone, so the second link is asked for
/// on its own.
fn a_cname_to_a_missing_name_keeps_the_chain() {
    const PORT: u16 = 5440;
    let child_ip = Ipv4Addr::new(127, 0, 0, 161);
    spawn_server("127.0.0.160", PORT, move |req| {
        referral(req, "test", "ns.test", child_ip)
    });
    spawn_server("127.0.0.161", PORT, |req| {
        let name = |text: &str| Name::from_str(text).unwrap();
        let mut m = base(req);
        m.header.authoritative = true;
        match req.questions[0].name.to_ascii_lower().as_str() {
            "alias.test" => m.answers.push(Record::new(
                name("alias.test"),
                300,
                RData::Cname(name("www.test")),
            )),
            asked => {
                if asked == "www.test" {
                    m.answers.push(Record::new(
                        name("www.test"),
                        300,
                        RData::Cname(name("gone.test")),
                    ));
                }
                m.header.rcode = ResponseCode::NXDomain.0;
                m.authorities.push(Record::new(
                    name("test"),
                    300,
                    RData::soa(onetdns_proto::Soa {
                        mname: name("ns.test"),
                        rname: name("admin.test"),
                        serial: 1,
                        refresh: 3600,
                        retry: 600,
                        expire: 86_400,
                        minimum: 300,
                    }),
                ));
            }
        }
        m
    });
    let rec = Recursor::new(
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 160)),
            PORT,
        )],
        Duration::from_secs(2),
    )
    .with_port(PORT)
    .with_test_loopback();

    for (qname, chain) in [
        ("www.test", vec!["www.test"]),
        ("alias.test", vec!["alias.test", "www.test"]),
    ] {
        let resp = answer(&rec, qname, RecordType::A);
        assert_eq!(resp.header.rcode, ResponseCode::NXDomain.0, "{qname}");
        assert_eq!(
            owners_of(&resp.answers, RecordType::CNAME),
            chain,
            "{qname}: 없는 이름으로 끝나는 별칭 사슬을 잘랐습니다"
        );
    }
}

#[test]
/// The CNAME a DNAME stands for answers a CNAME question, so the target is not asked and its
/// failure changes nothing. `nx.old.test` comes back NXDOMAIN, as from a server that followed the
/// DNAME to a missing name.
fn a_cname_question_under_a_dname_stops_at_the_dname() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const PORT: u16 = 5441;
    let child_ip = Ipv4Addr::new(127, 0, 0, 167);
    spawn_server("127.0.0.166", PORT, move |req| {
        referral(req, "test", "ns.test", child_ip)
    });
    let target_asked = Arc::new(AtomicUsize::new(0));
    let asked = target_asked.clone();
    spawn_server("127.0.0.167", PORT, move |req| {
        let name = |text: &str| Name::from_str(text).unwrap();
        let mut m = base(req);
        m.header.authoritative = true;
        let qname = req.questions[0].name.clone();
        let lower = qname.to_ascii_lower();
        if lower.ends_with("new.test") {
            asked.fetch_add(1, Ordering::Relaxed);
            m.header.rcode = ResponseCode::ServFail.0;
            return m;
        }
        let soa = Record::new(
            name("test"),
            300,
            RData::soa(onetdns_proto::Soa {
                mname: name("ns.test"),
                rname: name("admin.test"),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 300,
            }),
        );
        // The names above the DNAME exist without the type asked.
        let Some(leading) = lower.strip_suffix(".old.test") else {
            m.authorities.push(soa);
            return m;
        };
        let target = name(&format!("{leading}.new.test"));
        m.answers.extend([
            Record::new(name("old.test"), 300, RData::Dname(name("new.test"))),
            Record::new(qname, 300, RData::Cname(target)),
        ]);
        if leading == "nx" {
            m.header.rcode = ResponseCode::NXDomain.0;
            m.authorities.push(soa);
        }
        m
    });
    let rec = Recursor::new(
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 166)),
            PORT,
        )],
        Duration::from_secs(2),
    )
    .with_port(PORT)
    .with_test_loopback();

    for qname in ["www.old.test", "nx.old.test"] {
        let resp = answer(&rec, qname, RecordType::CNAME);
        assert_eq!(resp.header.rcode, ResponseCode::NoError.0, "{qname}");
        let types: Vec<RecordType> = resp.answers.iter().map(|record| record.rtype).collect();
        assert_eq!(types, [RecordType::DNAME, RecordType::CNAME], "{qname}");
    }
    assert_eq!(
        target_asked.load(Ordering::Relaxed),
        0,
        "CNAME 질문인데 DNAME 의 대상을 다시 물었습니다"
    );
}

fn owners_of(section: &[Record], rtype: RecordType) -> Vec<String> {
    section
        .iter()
        .filter(|record| record.rtype == rtype)
        .map(|record| record.name.to_ascii_lower())
        .collect()
}

#[test]
/// A validator behind this server checks the same records again, so a secure answer must carry
/// every proof it validated with: the denial at the end of an alias chain, and the proof that no
/// closer name exists for each wildcard expansion on the way. A chain with a broken link carries
/// nothing at all, and the root key sentinel reads the name asked, not the one its aliases reach.
fn a_signed_chain_keeps_its_proofs() {
    let name = |text: &str| Name::from_str(text).unwrap();
    let a = |owner: &str| Record::new(name(owner), 300, RData::A(Ipv4Addr::new(192, 0, 2, 7)));
    let cname =
        |owner: &str, target: &str| Record::new(name(owner), 300, RData::Cname(name(target)));
    let (root, anchor) = crate::testing::spawn_signed_test_zone(
        5441,
        ["127.0.0.162", "127.0.0.163"],
        onetdns_dnssec::sign::SignAlgorithm::default(),
        &[
            cname("www.test", "gone.test"),
            a("*.wild.test"),
            cname("*.alias.test", "host.test"),
            a("host.test"),
            cname("bad.test", "stripped.test"),
        ],
        &[a("stripped.test")],
    );
    let tag = anchor.key_tag;
    let rec = Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(5441)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);

    let dangling = answer(&rec, "www.test", RecordType::A);
    assert_eq!(dangling.header.rcode, ResponseCode::NXDomain.0);
    assert!(
        dangling.header.authentic_data,
        "서명된 CNAME 과 그 대상의 부재 증명을 검증하지 못했습니다"
    );
    assert_eq!(
        owners_of(&dangling.answers, RecordType::CNAME),
        ["www.test"]
    );
    assert_eq!(owners_of(&dangling.authorities, RecordType::SOA), ["test"]);

    let wildcard = answer(&rec, "x.wild.test", RecordType::A);
    assert!(wildcard.header.authentic_data);
    assert_eq!(owners_of(&wildcard.answers, RecordType::A), ["x.wild.test"]);
    assert_eq!(
        owners_of(&wildcard.authorities, RecordType::NSEC).len(),
        1,
        "와일드카드 답에서 증명을 지웠습니다"
    );

    let chained = answer(&rec, "a.alias.test", RecordType::A);
    assert!(chained.header.authentic_data);
    assert_eq!(
        owners_of(&chained.answers, RecordType::CNAME),
        ["a.alias.test"]
    );
    assert_eq!(owners_of(&chained.answers, RecordType::A), ["host.test"]);
    assert_eq!(
        owners_of(&chained.authorities, RecordType::NSEC).len(),
        1,
        "와일드카드로 확장한 별칭의 증명을 지웠습니다"
    );
    assert!(
        chained
            .authorities
            .iter()
            .all(|record| matches!(record.rtype, RecordType::NSEC | RecordType::RRSIG)),
        "검증하지 않은 레코드가 권한 구획에 남았습니다"
    );

    let broken = answer(&rec, "bad.test", RecordType::A);
    assert_eq!(broken.header.rcode, ResponseCode::ServFail.0);
    assert!(
        broken.answers.is_empty() && broken.authorities.is_empty(),
        "검증에 실패한 사슬의 레코드를 SERVFAIL 에 실었습니다"
    );

    let sentinel = |kind: &str| {
        let qname = format!("root-key-sentinel-{kind}-ta-{tag:05}.alias.test");
        answer(&rec, &qname, RecordType::A).header
    };
    assert!(sentinel("is").authentic_data);
    assert_eq!(
        sentinel("not").rcode,
        ResponseCode::ServFail.0,
        "별칭을 따라간 질의에서 root key sentinel 을 건너뛰었습니다"
    );
}

#[test]
/// An ML-DSA-44 signature does not fit a UDP answer, so the zone validates only if every truncated
/// answer, its DNSKEY set included, is asked again over TCP. The lane does not speak TCP and hands
/// such a query to the sync path.
fn a_post_quantum_zone_validates_over_tcp() {
    let host = Record::new(
        Name::from_str("host.test").unwrap(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 8)),
    );
    let (root, anchor) = crate::testing::spawn_signed_test_zone(
        5442,
        ["127.0.0.164", "127.0.0.165"],
        onetdns_dnssec::sign::SignAlgorithm::MlDsa44,
        std::slice::from_ref(&host),
        &[],
    );
    let rec = Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(5442)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);

    #[cfg(unix)]
    assert!(
        matches!(
            lane_completion(&rec, &host.name, RecordType::A),
            Some(crate::reactor::Completion::Retry(_))
        ),
        "레인이 잘린 답을 동기 경로에 넘기지 않았습니다"
    );
    let found = rec.resolve(&host.name, RecordType::A).expect("해석 성공");
    assert!(
        found.header.authentic_data,
        "ML-DSA-44 로 서명한 답을 검증하지 못했습니다"
    );
    assert!(found
        .answers
        .iter()
        .any(|record| record.name.eq_ignore_case(&host.name) && record.rdata == host.rdata));
    let missing = rec
        .resolve(&Name::from_str("missing.test").unwrap(), RecordType::A)
        .expect("해석 성공");
    assert_eq!(missing.header.rcode, ResponseCode::NXDomain.0);
    assert!(
        missing.header.authentic_data,
        "ML-DSA-44 로 서명한 부재 증명을 검증하지 못했습니다"
    );
}

#[test]
fn no_roots_errors() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    assert!(matches!(
        rec.resolve(&Name::from_str("x.com").unwrap(), RecordType::A),
        Err(RecurseError::NoRoots)
    ));
}
