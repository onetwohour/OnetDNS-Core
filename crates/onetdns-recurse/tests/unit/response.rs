use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use onetdns_proto::Record;

use crate::testing::{base, spawn_server, AMPLE};
use crate::{RecurseError, Recursor};

#[test]
fn non_in_records_cannot_drive_answers_referrals_or_glue() {
    let qname = Name::from_str("host.test").unwrap();
    let mut response = Message::query(1, qname.clone(), RecordType::A);
    response.header.response = true;
    response.header.authoritative = true;

    let mut answer = Record::new(qname.clone(), 300, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
    answer.class = DnsClass(3);
    response.answers.push(answer);
    assert!(!has_direct_qtype_answer(&response, &qname, RecordType::A));

    response.answers.clear();
    response.header.authoritative = false;
    let zone = Name::from_str("test").unwrap();
    let ns = Name::from_str("ns.test").unwrap();
    let mut referral = Record::new(zone.clone(), 300, RData::Ns(ns.clone()));
    referral.class = DnsClass(3);
    response.authorities.push(referral);
    let mut glue = Record::new(ns.clone(), 300, RData::A(Ipv4Addr::new(192, 0, 2, 53)));
    glue.class = DnsClass(3);
    response.additionals.push(glue);
    assert!(referral_zone(&response, &qname).is_none());

    let rec = Recursor::new(vec![], Duration::from_secs(1));
    assert!(rec.glue_addrs(&response, &[ns], &zone).addrs.is_empty());
}

#[test]
fn a_referral_leads_to_the_deepest_cut_above_the_name() {
    let name = |text| Name::from_str(text).unwrap();
    let ns = |zone, server| Record::new(name(zone), 300, RData::Ns(name(server)));
    let mut response = Message::query(1, name("www.deep.sub.test"), RecordType::A);
    response.header.response = true;
    let mut chaos = ns("deep.sub.test", "ns.chaos");
    chaos.class = DnsClass(3);
    let mut chaos_beside = ns("sub.test", "ns.chaos");
    chaos_beside.class = DnsClass(3);
    response.authorities = vec![
        ns("test", "ns.test"),
        ns("sub.test", "ns1.sub.test"),
        ns("a.far.longer.name.elsewhere", "ns.elsewhere"),
        chaos,
        chaos_beside,
        ns("SUB.test", "ns2.sub.test"),
    ];
    let zone = referral_zone(&response, &name("www.deep.sub.test")).unwrap();
    assert_eq!(zone, &name("sub.test"));
    assert_eq!(
        referral_servers(&response, zone),
        [name("ns1.sub.test"), name("ns2.sub.test")]
    );
}

#[test]
fn any_query_accepts_normal_rrset_response() {
    let qname = Name::from_str("host.test").unwrap();
    let zone = Name::from_str("test").unwrap();
    let mut resp = Message::query(1, qname.clone(), RecordType::ANY);
    resp.header.response = true;
    resp.header.authoritative = true;
    resp.answers.push(Record::new(
        qname.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ));
    resp.answers.push(Record::new(
        qname.clone(),
        300,
        RData::Aaaa("2001:db8::1".parse().unwrap()),
    ));

    assert!(
        has_direct_qtype_answer(&resp, &qname, RecordType::ANY),
        "A/AAAA를 가진 ANY 응답은 직접 답변이어야 한다"
    );
    assert!(is_relevant_positive(&resp, &qname, RecordType::ANY));
    let req = Message::query(1, qname.clone(), RecordType::ANY);
    assert!(response_usable_for_iteration(
        &resp,
        &req.questions[0],
        &zone
    ));

    let mut out = resp.clone();
    sanitize_terminal_response(&mut out, &qname, RecordType::ANY, Terminal::Answer, None);
    assert_eq!(
        out.answers.len(),
        2,
        "ANY 응답의 A·AAAA RRset이 유지되어야 한다"
    );
}

#[test]
fn a_negative_answer_from_a_hidden_child_is_usable() {
    let zone = Name::from_str("parent.test").unwrap();
    let qname = Name::from_str("l.parent.test").unwrap();
    let query = Message::query(1, qname.clone(), RecordType::AAAA);
    let soa = |owner: &str| {
        Record::new(
            Name::from_str(owner).unwrap(),
            300,
            RData::soa(onetdns_proto::Soa {
                mname: Name::from_str("ns.parent.test").unwrap(),
                rname: Name::from_str("hostmaster.parent.test").unwrap(),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 300,
            }),
        )
    };
    for rcode in [ResponseCode::NoError.0, ResponseCode::NXDomain.0] {
        let mut resp = query.clone();
        resp.header.response = true;
        resp.header.authoritative = true;
        resp.header.rcode = rcode;
        resp.authorities.push(soa("l.parent.test"));
        assert!(response_usable_for_iteration(
            &resp,
            &query.questions[0],
            &zone
        ));
        assert_eq!(hidden_zone_cut(&resp, &qname, &zone), Some(qname.clone()));

        let mut not_authoritative = resp.clone();
        not_authoritative.header.authoritative = false;
        assert!(!response_usable_for_iteration(
            &not_authoritative,
            &query.questions[0],
            &zone
        ));

        let mut elsewhere = resp.clone();
        elsewhere.authorities = vec![soa("other.parent.test")];
        assert!(!response_usable_for_iteration(
            &elsewhere,
            &query.questions[0],
            &zone
        ));
        assert_eq!(hidden_zone_cut(&elsewhere, &qname, &zone), None);
    }
}

fn signed_by(zone: &str) -> Record {
    let signer = Name::from_str(zone).unwrap();
    let signature = onetdns_dnssec::Rrsig {
        type_covered: 0,
        algorithm: 0,
        labels: 0,
        original_ttl: 0,
        expiration: 0,
        inception: 0,
        key_tag: 0,
        signer: signer.clone(),
        signature: vec![0],
    };
    let rdata = RData::Unknown(RecordType::RRSIG.0, signature.rdata_bytes());
    Record::new(signer, 300, rdata)
}

#[test]
fn only_a_signature_names_the_zone_that_signed() {
    let zone = Name::from_str("parent.test").unwrap();
    let qname = Name::from_str("l.parent.test").unwrap();
    let mut resp = Message::query(1, qname.clone(), RecordType::A);
    resp.header.response = true;
    resp.header.authoritative = true;
    let signature = signed_by("l.parent.test");
    let RData::Unknown(_, rdata) = signature.rdata.clone() else {
        unreachable!();
    };
    let other = Record::new(qname.clone(), 300, RData::Unknown(65_280, rdata));
    for (record, cut) in [(signature, Some(qname.clone())), (other, None)] {
        resp.answers = vec![record];
        assert_eq!(hidden_zone_cut(&resp, &qname, &zone), cut);
    }
}

#[test]
fn bare_authoritative_nodata_is_terminal_and_usable() {
    let qname = Name::from_str("host.gslb.test").unwrap();
    let zone = Name::from_str("gslb.test").unwrap();
    let query = Message::query(1, qname.clone(), RecordType::AAAA);
    let mut resp = query.clone();
    resp.header.response = true;
    resp.header.authoritative = true;

    assert!(response_usable_for_iteration(
        &resp,
        &query.questions[0],
        &zone
    ));
    assert!(is_terminal_response(&resp, &qname, &zone));

    let mut not_authoritative = resp.clone();
    not_authoritative.header.authoritative = false;
    assert!(!response_usable_for_iteration(
        &not_authoritative,
        &query.questions[0],
        &zone
    ));
    assert!(!is_terminal_response(&not_authoritative, &qname, &zone));

    let mut delegation = resp.clone();
    delegation.authorities.push(Record::new(
        qname.clone(),
        300,
        RData::Ns(Name::from_str("ns.host.gslb.test").unwrap()),
    ));
    assert!(!is_bare_authoritative_nodata(&delegation, &qname, &zone));
    assert!(!is_terminal_response(&delegation, &qname, &zone));

    let other_zone = Name::from_str("other.test").unwrap();
    assert!(!is_bare_authoritative_nodata(&resp, &qname, &other_zone));
    assert!(!is_terminal_response(&resp, &qname, &other_zone));

    let mut unrelated_answer = resp.clone();
    unrelated_answer.answers.push(Record::new(
        Name::from_str("elsewhere.gslb.test").unwrap(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ));
    assert!(!is_terminal_response(&unrelated_answer, &qname, &zone));
}

#[test]
fn dname_yxdomain_is_terminal_and_usable() {
    let owner = Name::from_str("sub.test").unwrap();
    let qname = Name::from_str("x.sub.test").unwrap();
    let zone = Name::from_str("test").unwrap();
    let mut resp = Message::query(1, qname.clone(), RecordType::A);
    resp.header.response = true;
    resp.header.authoritative = true;
    resp.header.rcode = ResponseCode::YXDomain.0;
    resp.answers.push(Record::new(
        owner.clone(),
        300,
        RData::Dname(Name::from_str("target.example").unwrap()),
    ));

    assert!(is_dname_yxdomain(&resp, &qname));
    let req = Message::query(1, qname.clone(), RecordType::A);
    assert!(
        response_usable_for_iteration(&resp, &req.questions[0], &zone),
        "권한적 YXDOMAIN은 재시도 대상이 아니라 usable해야 한다"
    );

    assert!(!is_dname_yxdomain(&resp, &owner));
}

#[test]
fn out_of_bailiwick_dname_is_stripped() {
    let zone = Name::from_str("sub.example.com").unwrap();
    let mut resp = Message::default();
    resp.answers.push(Record::new(
        Name::from_str("sub.example.com").unwrap(),
        300,
        RData::Dname(Name::from_str("ok.example.net").unwrap()),
    ));
    resp.answers.push(Record::new(
        Name::from_str("example.com").unwrap(),
        300,
        RData::Dname(Name::from_str("evil.example.net").unwrap()),
    ));
    resp.answers.push(Record::new(
        Name::from_str("host.sub.example.com").unwrap(),
        300,
        RData::A(Ipv4Addr::new(1, 2, 3, 4)),
    ));

    strip_out_of_bailiwick_dnames(&mut resp, &zone);

    assert_eq!(resp.answers.len(), 2, "bailiwick 밖 DNAME 1건 제거");
    assert!(
        resp.answers
            .iter()
            .all(|r| !matches!(&r.rdata, RData::Dname(_)) || is_within(&r.name, &zone)),
        "남은 DNAME은 zone 이내여야 함"
    );
    assert!(
        resp.answers.iter().any(|r| matches!(&r.rdata, RData::A(_))),
        "비-DNAME 레코드는 유지"
    );
}

#[test]
fn unrelated_positive_answer_is_not_terminal() {
    const PORT: u16 = 5396;
    let root = spawn_server("127.0.0.60", PORT, move |req| {
        let mut response = base(req);
        response.header.authoritative = true;
        response.answers.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            3600,
            RData::A(Ipv4Addr::new(127, 0, 0, 61)),
        ));
        let asked = &req.questions[0].name;
        if asked.to_ascii_lower().ends_with("signed") {
            response.answers.push(signed_by("signed"));
        }
        response
    });

    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback();
    for victim in ["victim.test", "victim.signed"] {
        let result = rec.resolve(&Name::from_str(victim).unwrap(), RecordType::A);
        assert!(
            matches!(result, Err(RecurseError::NoReachableNs)),
            "{victim}: {result:?}"
        );
    }
}

#[test]
fn terminal_response_strips_unrelated_sections() {
    const PORT: u16 = 5399;
    let root_ip = Ipv4Addr::new(127, 0, 0, 65);
    spawn_server("127.0.0.65", PORT, move |req| {
        let mut response = base(req);
        response.header.authoritative = true;
        response.answers.push(Record::new(
            req.questions[0].name.clone(),
            300,
            RData::A(Ipv4Addr::new(1, 2, 3, 4)),
        ));
        response.answers.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            3600,
            RData::A(Ipv4Addr::new(6, 6, 6, 6)),
        ));
        response.authorities.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            3600,
            RData::Ns(Name::from_str("ns.attacker.invalid").unwrap()),
        ));
        response.additionals.push(Record::new(
            Name::from_str("ns.attacker.invalid").unwrap(),
            3600,
            RData::A(Ipv4Addr::new(6, 6, 6, 6)),
        ));
        response
    });

    let rec = Recursor::new(vec![SocketAddr::new(IpAddr::V4(root_ip), PORT)], AMPLE)
        .with_port(PORT)
        .with_test_loopback();
    let response = rec
        .resolve(&Name::from_str("victim").unwrap(), RecordType::A)
        .expect("관련 A는 반환되어야 함");
    assert_eq!(response.answers.len(), 1);
    assert!(response.answers[0]
        .name
        .eq_ignore_case(&Name::from_str("victim").unwrap()));
    assert!(response.authorities.is_empty());
    assert!(response.additionals.is_empty());
}

#[test]
fn unrelated_soa_cannot_prove_nxdomain() {
    const PORT: u16 = 5397;
    let root = spawn_server("127.0.0.62", PORT, move |req| {
        let mut response = base(req);
        response.header.authoritative = true;
        response.header.rcode = ResponseCode::NXDomain.0;
        response.authorities.push(Record::new(
            Name::from_str("attacker.invalid").unwrap(),
            300,
            RData::soa(onetdns_proto::Soa {
                mname: Name::from_str("ns.attacker.invalid").unwrap(),
                rname: Name::from_str("hostmaster.attacker.invalid").unwrap(),
                serial: 1,
                refresh: 300,
                retry: 60,
                expire: 3600,
                minimum: 60,
            }),
        ));
        response
    });

    for strict in [false, true] {
        let rec = Recursor::new(vec![root], AMPLE)
            .with_port(PORT)
            .with_test_loopback()
            .with_qname_min_strict(strict);
        let result = rec.resolve(&Name::from_str("victim.test").unwrap(), RecordType::A);
        assert!(
            matches!(result, Err(RecurseError::NoReachableNs)),
            "{strict}: {result:?}"
        );
    }
}
