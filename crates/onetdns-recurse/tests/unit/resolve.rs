use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_dnssec::sign::SignAlgorithm;
use onetdns_proto::{Edns, RData, ResponseCode};

use crate::testing::{
    a_answer, base, dnskey_rec, ecdsa_key, referral, rrsig_rec, spawn_server,
    spawn_signed_test_zone, SignedZones,
};

#[test]
/// What a failed resolution found stays cached, so the next one has only the rest to find.
fn a_question_asked_again_goes_on_from_the_delegations_found() {
    const PORT: u16 = 5421;
    let child = Ipv4Addr::new(127, 0, 0, 87);
    let root_asked = Arc::new(AtomicUsize::new(0));
    let asked = root_asked.clone();
    let root = spawn_server("127.0.0.86", PORT, move |req| {
        asked.fetch_add(1, Ordering::SeqCst);
        referral(req, "found.test", "ns.found.test", child)
    });
    let rec = Recursor::new(vec![root], Duration::from_millis(500))
        .with_port(PORT)
        .with_test_loopback();
    let qname = Name::from_str("host.found.test").unwrap();
    assert_eq!(
        rec.resolve(&qname, RecordType::A).err(),
        Some(RecurseError::NoResponse)
    );
    let asked = root_asked.load(Ordering::SeqCst);
    spawn_server(&child.to_string(), PORT, move |req| a_answer(req, child));
    rec.resolve(&qname, RecordType::A)
        .expect("되살아난 서버의 답을 받지 못했습니다");
    assert_eq!(
        root_asked.load(Ordering::SeqCst),
        asked,
        "이미 찾은 위임을 루트에 다시 물었습니다"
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
        !rec.validates(false),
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
/// The server vouches for nothing the client did not ask for, nor for data it did not validate.
fn an_answer_carries_only_the_records_asked_for() {
    const ASKED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);
    let root = spawn_server("127.0.0.1", 0, |req| {
        let mut m = a_answer(req, ASKED);
        m.header.authentic_data = true;
        let other = Name::from_str("other").unwrap();
        let address = Record::new(other.clone(), 300, RData::A(ASKED));
        m.answers.push(address.clone());
        m.authorities
            .push(Record::new(Name::root(), 300, RData::Ns(other)));
        m.additionals.push(address);
        m
    });
    let rec = Recursor::new(vec![root], Duration::from_secs(2)).with_test_loopback();
    let answer = answer(&rec, "example", RecordType::A);
    assert_eq!(owners_of(&answer.answers, RecordType::A), ["example"]);
    assert!(answer.authorities.is_empty(), "{answer:?}");
    assert!(answer
        .additionals
        .iter()
        .all(|record| record.rtype == RecordType::OPT));
    assert!(!answer.header.authoritative && !answer.header.authentic_data);
}

#[test]
fn an_answer_comes_with_the_name_servers_it_was_found_through() {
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
    let root = spawn_server("127.0.0.1", PORT, move |req| {
        referral(req, "com", "ns.com", com_ip)
    });

    let rec = Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback();
    let qname = Name::from_str("www.example.com").unwrap();
    let found = rec
        .resolve_query(&qname, RecordType::A, false)
        .expect("해석 성공");
    assert_eq!(found.message.answers.len(), 1);
    let names: Vec<_> = found.servers.names().map(Name::to_ascii_lower).collect();
    assert_eq!(names, ["ns.com", "ns.example.com"]);
    let addresses: Vec<_> = found.servers.addresses().collect();
    assert_eq!(addresses, [root_ip, com_ip, auth_ip]);
    assert_eq!(
        found.answered_by,
        Some(SocketAddr::new(auth_ip.into(), PORT))
    );
}

fn answer(rec: &Recursor, qname: &str, qtype: RecordType) -> Message {
    rec.resolve(&Name::from_str(qname).unwrap(), qtype)
        .expect("해석 성공")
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
            Record::new(qname, 300, RData::Cname(target.clone())),
        ]);
        m.additionals
            .push(Record::new(target, 300, RData::A(child_ip)));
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
        assert!(resp.authorities.is_empty(), "{qname}");
        assert!(
            owners_of(&resp.additionals, RecordType::A).is_empty(),
            "{qname}: 묻지 않은 레코드를 답에 남겼습니다"
        );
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
    let (root, anchor) = spawn_signed_test_zone(
        5441,
        ["127.0.0.162", "127.0.0.163"],
        SignAlgorithm::default(),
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
fn an_insecure_alias_of_a_secure_name_is_not_answered_as_validated() {
    const PORT: u16 = 5467;
    let name = |text: &str| Name::from_str(text).unwrap();
    let address = RData::A(Ipv4Addr::new(192, 0, 2, 7));
    let (root, anchor) = spawn_signed_test_zone(
        PORT,
        ["127.0.0.238", "127.0.0.239"],
        SignAlgorithm::default(),
        &[
            Record::new(name("host.test"), 300, address),
            Record::new(name("www.plain.test"), 300, RData::Cname(name("host.test"))),
        ],
        &[],
    );
    let rec = Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor])
        .with_domain_insecure(vec![name("plain.test")]);
    for (qname, secure) in [("host.test", true), ("www.plain.test", false)] {
        let found = answer(&rec, qname, RecordType::A);
        assert_eq!(owners_of(&found.answers, RecordType::A), ["host.test"]);
        assert_eq!(found.header.authentic_data, secure, "{qname}");
    }
}

#[test]
/// Whatever the target holds, the answer cannot be validated any more.
fn the_target_of_a_bogus_alias_is_not_asked() {
    const PORT: u16 = 5461;
    let forged = Record::new(
        Name::from_str("www.test").unwrap(),
        300,
        RData::Cname(Name::from_str("target.other").unwrap()),
    );
    let zones = SignedZones::new("127.0.0.228", SignAlgorithm::default(), &[], &[forged]);
    let anchor = zones.anchor.clone();
    let zones = Arc::new(zones);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (log, above) = (seen.clone(), zones.clone());
    let root = spawn_server("127.0.0.227", PORT, move |req| {
        let asked = req.questions[0].name.to_ascii_lower();
        log.lock().unwrap().push(asked);
        above.root_answer(req)
    });
    spawn_server("127.0.0.228", PORT, move |req| zones.test_answer(req));
    let rec = Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let answer = answer(&rec, "www.test", RecordType::A);
    assert_eq!(answer.header.rcode, ResponseCode::ServFail.0);
    let seen = seen.lock().unwrap();
    assert!(
        !seen.iter().any(|name| name.ends_with("other")),
        "서명 없는 별칭의 대상을 물었습니다: {seen:?}"
    );
}

#[test]
/// An ML-DSA-44 signature does not fit a UDP answer, so the zone validates only if every truncated
/// answer, its DNSKEY set included, is asked again over TCP.
fn a_post_quantum_zone_validates_over_tcp() {
    let host = Record::new(
        Name::from_str("host.test").unwrap(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 8)),
    );
    let (root, anchor) = spawn_signed_test_zone(
        5442,
        ["127.0.0.164", "127.0.0.165"],
        SignAlgorithm::MlDsa44,
        std::slice::from_ref(&host),
        &[],
    );
    let rec = Recursor::new(vec![root], Duration::from_secs(2))
        .with_port(5442)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);

    let found = answer(&rec, "host.test", RecordType::A);
    assert!(
        found.header.authentic_data,
        "ML-DSA-44 로 서명한 답을 검증하지 못했습니다"
    );
    assert!(found
        .answers
        .iter()
        .any(|record| record.name.eq_ignore_case(&host.name) && record.rdata == host.rdata));
    let missing = answer(&rec, "missing.test", RecordType::A);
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
        Err(RecurseError::NoReachableNs)
    ));
}
