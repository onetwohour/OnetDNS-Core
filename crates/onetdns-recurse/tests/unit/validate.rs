use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_dnssec::sign::SignAlgorithm;
use onetdns_proto::RData;

use crate::exchange::Asked;
use crate::keys::ZoneTrust;
use crate::response::{is_authoritative_negative, sanitize_terminal_response, Terminal};
use crate::testing::{
    a_answer, bare_step, base, ecdsa_key, nsec_rec, referral, rrsig_rec, soa, spawn_server,
    spawn_signed_test_zone, trusted, SignedZone, AMPLE, BOGUS_ANSWERS,
};

#[test]
fn rrsig_query_is_insecure_not_bogus() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let qname = Name::from_str("host.test").unwrap();
    let mut resp = Message::query(1, qname.clone(), RecordType::RRSIG);
    resp.header.response = true;
    let verdict =
        rec.validate_terminal(&qname, RecordType::RRSIG, Terminal::Answer, &resp, &[], &[]);
    assert!(
        matches!(verdict, Ok((SecurityStatus::Insecure, _))),
        "qtype=RRSIG는 Insecure여야 한다(Bogus 아님)"
    );
}

#[test]
fn terminal_denial_uses_chain_apex_not_descendant_soa() {
    let apex = Name::from_str("test").unwrap();
    let qname = Name::from_str("host.test").unwrap();
    let soa = onetdns_proto::Soa {
        mname: Name::from_str("ns.test").unwrap(),
        rname: Name::from_str("hostmaster.test").unwrap(),
        serial: 1,
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 300,
    };
    let mut response = Message::default();
    response.header.authoritative = true;
    response.header.rcode = ResponseCode::NXDomain.0;
    response
        .authorities
        .push(Record::new(qname.clone(), 3600, RData::soa(soa.clone())));

    assert!(
        !is_authoritative_negative(&response, &qname, &apex),
        "하위 owner의 SOA는 현재 zone의 최종 부재 응답이 아님"
    );

    let child = Name::from_str("sub.test").unwrap();
    let child_qname = Name::from_str("host.sub.test").unwrap();
    let mut lame = Message::default();
    lame.header.authoritative = true;
    lame.header.rcode = ResponseCode::NXDomain.0;
    lame.authorities
        .push(Record::new(apex.clone(), 3600, RData::soa(soa.clone())));
    assert!(
        !is_authoritative_negative(&lame, &child_qname, &child),
        "위임 지점보다 위의 SOA는 그 자식 zone의 부재 증명이 아님"
    );

    response
        .authorities
        .push(Record::new(apex.clone(), 3600, RData::soa(soa)));
    response
        .authorities
        .push(nsec_rec("host.test", "z.test", &[1, 46, 47]));
    sanitize_terminal_response(
        &mut response,
        &qname,
        RecordType::AAAA,
        Terminal::Denial,
        Some(&apex),
    );

    let retained_soa: Vec<&Record> = response
        .authorities
        .iter()
        .filter(|record| record.rtype == RecordType::SOA)
        .collect();
    assert_eq!(retained_soa.len(), 1);
    assert!(retained_soa[0].name.eq_ignore_case(&apex));
    assert!(response
        .authorities
        .iter()
        .any(|record| record.rtype == RecordType::NSEC));
}

#[test]
fn terminal_denial_requires_leaf_apex_signatures() {
    let (signing_key, key) = ecdsa_key(63);
    let apex = Name::from_str("test").unwrap();
    let qname = Name::from_str("host.test").unwrap();
    let anchor = onetdns_dnssec::Ds::from_dnskey(&key, &apex, 2).unwrap();
    let rec = Recursor::new(vec![], Duration::from_secs(1)).with_trust_anchors(vec![anchor]);
    let anchors = rec.trust_anchors.load_full();
    let secure = ZoneTrust::Secure(Arc::from(vec![key.clone()]));
    rec.learn(&apex, trusted(secure, &anchors, 300));
    let chain = [bare_step(&apex)];
    let soa = Record::new(
        apex,
        3600,
        RData::soa(onetdns_proto::Soa {
            mname: Name::from_str("ns.test").unwrap(),
            rname: Name::from_str("hostmaster.test").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }),
    );
    let soa_sig = rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::SOA.0,
        std::slice::from_ref(&soa),
    );
    let nsec = nsec_rec("host.test", "z.test", &[1, 46, 47]);
    let status = |signer: &str, soa_record: &Record, include_soa_sig: bool| {
        let mut response = Message::default();
        response.authorities.push(soa_record.clone());
        if include_soa_sig {
            response.authorities.push(soa_sig.clone());
        }
        response.authorities.push(nsec.clone());
        response.authorities.push(rrsig_rec(
            &signing_key,
            &key,
            signer,
            RecordType::NSEC.0,
            std::slice::from_ref(&nsec),
        ));
        let verdict = rec.validate_terminal(
            &qname,
            RecordType::AAAA,
            Terminal::Denial,
            &response,
            &chain,
            &[],
        );
        let Ok((status, _)) = verdict else {
            panic!("검증한 키가 캐시에 있는데 키를 찾습니다");
        };
        status
    };

    assert_eq!(status("test", &soa, true), SecurityStatus::Secure);
    assert_eq!(
        status(".", &soa, true),
        SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS),
        "암호학적으로 유효해도 업스트림 zone signer의 최종 NSEC는 거부"
    );
    assert_eq!(
        status("test", &soa, false),
        SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS),
        "서명되지 않은 SOA를 포함한 부재 응답은 AD를 주장하면 안 됨"
    );
    let mut forged_soa = soa.clone();
    let RData::Soa(forged) = &mut forged_soa.rdata else {
        unreachable!()
    };
    forged.serial += 1;
    assert_eq!(
        status("test", &forged_soa, true),
        SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS),
        "유효한 SOA 서명에 변조된 SOA를 붙여도 거부"
    );
}

#[test]
fn denial_validation_ignores_superfluous_signed_nsec_records() {
    let (signing_key, key) = ecdsa_key(64);
    let apex = Name::from_str("test").unwrap();
    let qname = Name::from_str("host.test").unwrap();
    let recursor = Recursor::new(vec![], Duration::from_secs(1));
    let chain = [bare_step(&apex)];
    let soa = Record::new(
        apex,
        3600,
        RData::soa(onetdns_proto::Soa {
            mname: Name::from_str("ns.test").unwrap(),
            rname: Name::from_str("hostmaster.test").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }),
    );
    let mut response = Message::default();
    response.authorities.push(soa.clone());
    response.authorities.push(rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::SOA.0,
        std::slice::from_ref(&soa),
    ));

    for i in 0..32 {
        let record = nsec_rec(
            &format!("a{i:02}.test"),
            &format!("a{i:02}z.test"),
            &[RecordType::A.0, RecordType::RRSIG.0, RecordType::NSEC.0],
        );
        response.authorities.push(record.clone());
        response.authorities.push(rrsig_rec(
            &signing_key,
            &key,
            "test",
            RecordType::NSEC.0,
            std::slice::from_ref(&record),
        ));
    }
    let needed = nsec_rec(
        "host.test",
        "z.test",
        &[RecordType::A.0, RecordType::RRSIG.0, RecordType::NSEC.0],
    );
    response.authorities.push(needed.clone());
    response.authorities.push(rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::NSEC.0,
        std::slice::from_ref(&needed),
    ));

    assert_eq!(
        recursor
            .validate_with_keys(
                &qname,
                RecordType::AAAA,
                Terminal::Denial,
                &response,
                &chain,
                &[key],
            )
            .0,
        SecurityStatus::Secure,
        "무관한 서명 RRset의 개수가 검증 순서나 판정을 좌우하면 안 된다"
    );
}

#[test]
fn validated_denial_carries_only_the_proven_records() {
    let (signing_key, key) = ecdsa_key(81);
    let (attacker_key, attacker_pub) = ecdsa_key(82);
    let apex = Name::from_str("test").unwrap();
    let qname = Name::from_str("host.test").unwrap();
    let recursor = Recursor::new(vec![], Duration::from_secs(1));
    let chain = [bare_step(&apex)];
    let soa = Record::new(
        apex.clone(),
        3600,
        RData::soa(onetdns_proto::Soa {
            mname: Name::from_str("ns.test").unwrap(),
            rname: Name::from_str("hostmaster.test").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }),
    );
    let mut response = Message::default();
    response.authorities.push(soa.clone());
    response.authorities.push(rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::SOA.0,
        std::slice::from_ref(&soa),
    ));
    let proven = nsec_rec(
        "host.test",
        "hosta.test",
        &[RecordType::A.0, RecordType::RRSIG.0, RecordType::NSEC.0],
    );
    response.authorities.push(proven.clone());
    response.authorities.push(rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::NSEC.0,
        std::slice::from_ref(&proven),
    ));
    let forged = nsec_rec(
        "test",
        "host.test",
        &[
            RecordType::NS.0,
            RecordType::SOA.0,
            RecordType::RRSIG.0,
            RecordType::NSEC.0,
        ],
    );
    response.authorities.push(forged.clone());
    response.authorities.push(rrsig_rec(
        &attacker_key,
        &attacker_pub,
        "test",
        RecordType::NSEC.0,
        std::slice::from_ref(&forged),
    ));

    let (status, validated) = recursor.validate_with_keys(
        &qname,
        RecordType::AAAA,
        Terminal::Denial,
        &response,
        &chain,
        &[key],
    );
    assert_eq!(
        status,
        SecurityStatus::Secure,
        "실제 증명은 유효하므로 Secure"
    );
    assert!(validated.answers.is_empty());
    let records = validated.authorities;
    assert!(
        records
            .iter()
            .any(|record| record.rtype == RecordType::NSEC && record.name.eq_ignore_case(&qname)),
        "검증한 증명 NSEC은 남아야 합니다"
    );
    assert!(
        records.iter().any(|record| record.rtype == RecordType::SOA),
        "부정 수명의 근거인 SOA는 남아야 합니다"
    );
    assert!(
        !records
            .iter()
            .any(|record| record.rtype == RecordType::NSEC && record.name.eq_ignore_case(&apex)),
        "검증에 쓰이지 않은 끼워 넣은 NSEC은 남으면 안 됩니다"
    );
    assert!(
        !records.iter().any(|record| {
            record.rtype == RecordType::RRSIG
                && record.name.eq_ignore_case(&apex)
                && onetdns_dnssec::Rrsig::from_record(record)
                    .is_some_and(|signature| signature.type_covered == RecordType::NSEC.0)
        }),
        "끼워 넣은 NSEC의 서명도 남으면 안 됩니다"
    );
}

#[test]
fn answer_rrsigs_share_one_verification_budget() {
    let (signing_key, key) = ecdsa_key(65);
    let apex = Name::from_str("test").unwrap();
    let qname = Name::from_str("host.test").unwrap();
    let chain = [bare_step(&apex)];
    let answer = Record::new(qname.clone(), 3600, RData::A(Ipv4Addr::new(192, 0, 2, 65)));
    let other = Record::new(qname.clone(), 3600, RData::A(Ipv4Addr::new(192, 0, 2, 66)));
    let invalid_for_answer = rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::A.0,
        std::slice::from_ref(&other),
    );
    let valid = rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::A.0,
        std::slice::from_ref(&answer),
    );
    let recursor = Recursor::new(vec![], Duration::from_secs(1));
    let verdict = |invalid_count| {
        let mut response = Message::default();
        response.answers.push(answer.clone());
        response.answers.extend(std::iter::repeat_n(
            invalid_for_answer.clone(),
            invalid_count,
        ));
        response.answers.push(valid.clone());
        recursor
            .validate_with_keys(
                &qname,
                RecordType::A,
                Terminal::Answer,
                &response,
                &chain,
                std::slice::from_ref(&key),
            )
            .0
    };

    assert_eq!(
        verdict(1),
        SecurityStatus::Secure,
        "틀린 서명 하나 뒤의 정상 서명은 검증해야 한다"
    );
    assert_eq!(
        verdict(2),
        SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS),
        "후보마다 예산을 새로 주면 KeyTrap 을 막지 못한다"
    );
}

#[test]
fn denial_rrsets_share_one_response_verification_budget() {
    let (signing_key, key) = ecdsa_key(66);
    let apex = Name::from_str("test").unwrap();
    let qname = Name::from_str("host.test").unwrap();
    let chain = [bare_step(&apex)];
    let soa = Record::new(
        apex,
        3600,
        RData::soa(onetdns_proto::Soa {
            mname: Name::from_str("ns.test").unwrap(),
            rname: Name::from_str("hostmaster.test").unwrap(),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 300,
        }),
    );
    let soa_sig = rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::SOA.0,
        std::slice::from_ref(&soa),
    );
    let nsec = nsec_rec(
        "host.test",
        "z.test",
        &[RecordType::A.0, RecordType::RRSIG.0, RecordType::NSEC.0],
    );
    let nsec_sig = rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::NSEC.0,
        std::slice::from_ref(&nsec),
    );
    let other_nsec = nsec_rec("host.test", "y.test", &[RecordType::A.0]);
    let invalid_nsec_sig = rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::NSEC.0,
        std::slice::from_ref(&other_nsec),
    );
    let recursor = Recursor::new(vec![], Duration::from_secs(1));
    let verdict = |invalid_nsec: usize| {
        let mut response = Message::default();
        response.authorities.push(soa.clone());
        response.authorities.push(soa_sig.clone());
        response.authorities.push(nsec.clone());
        response
            .authorities
            .extend(std::iter::repeat_n(invalid_nsec_sig.clone(), invalid_nsec));
        response.authorities.push(nsec_sig.clone());
        recursor
            .validate_with_keys(
                &qname,
                RecordType::AAAA,
                Terminal::Denial,
                &response,
                &chain,
                std::slice::from_ref(&key),
            )
            .0
    };

    assert_eq!(
        verdict(2),
        SecurityStatus::Secure,
        "SOA 에서 검증된 서명만큼 NSEC 의 실패를 더 받아야 한다"
    );
    assert_eq!(
        verdict(3),
        SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS),
        "실패한 검사가 검증된 검사보다 둘 넘게 많아졌습니다"
    );
}

#[test]
fn a_secure_any_answer_keeps_its_first_rrset() {
    let (signing_key, key) = ecdsa_key(66);
    let apex = Name::from_str("test").unwrap();
    let chain = [bare_step(&apex)];
    let a = Record::new(apex.clone(), 3600, RData::A(Ipv4Addr::new(192, 0, 2, 66)));
    let txt = Record::new(
        apex.clone(),
        3600,
        RData::Unknown(RecordType::TXT.0, b"\x02ok".to_vec()),
    );
    let mut response = Message::default();
    // At the apex the DS belongs to the zone above.
    response.answers.push(Record::new(
        apex.clone(),
        3600,
        RData::Unknown(RecordType::DS.0, vec![0; 36]),
    ));
    for record in [a, txt] {
        let signature = rrsig_rec(
            &signing_key,
            &key,
            "test",
            record.rtype.0,
            std::slice::from_ref(&record),
        );
        response.answers.push(record);
        response.answers.push(signature);
    }

    let recursor = Recursor::new(vec![], Duration::from_secs(1));
    let (status, validated) = recursor.validate_with_keys(
        &apex,
        RecordType::ANY,
        Terminal::Answer,
        &response,
        &chain,
        &[key],
    );
    assert_eq!(
        status,
        SecurityStatus::Secure,
        "서명된 ANY 답을 거부했습니다"
    );
    assert_eq!(
        validated.answers.len(),
        2,
        "첫 RRset 과 그 서명만 남아야 합니다"
    );
    assert!(
        !validated
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::DS),
        "위 영역의 DS 가 검증 없이 남았습니다"
    );
}

#[test]
fn an_any_answer_carries_its_first_rrset_and_the_signature() {
    const PORT: u16 = 5435;
    let host = Name::from_str("host.test").unwrap();
    let records = [
        RData::A(Ipv4Addr::new(10, 0, 0, 9)),
        RData::Unknown(65280, vec![1]),
    ];
    let records = records.map(|rdata| Record::new(host.clone(), 3600, rdata));
    let (root, anchor) = spawn_signed_test_zone(
        PORT,
        ["127.0.0.46", "127.0.0.47"],
        SignAlgorithm::default(),
        &records,
        &[],
    );
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let answer = rec.resolve(&host, RecordType::ANY).expect("해석 성공");
    assert_eq!(
        answer.header.rcode,
        ResponseCode::NoError.0,
        "서명된 ANY 답을 거부했습니다"
    );
    assert!(
        answer.header.authentic_data,
        "검증한 ANY 답에 AD 가 없습니다"
    );
    let (signatures, data): (Vec<_>, Vec<_>) = answer
        .answers
        .iter()
        .partition(|record| record.rtype == RecordType::RRSIG);
    assert_eq!(
        (data.len(), signatures.len()),
        (1, 1),
        "ANY 답에는 첫 RRset 과 그 서명만 남아야 합니다"
    );
}

#[test]
fn an_answer_with_a_forged_signature_becomes_servfail() {
    const PORT: u16 = 5411;
    let host = Name::from_str("host.test").unwrap();
    let address = Record::new(host.clone(), 3600, RData::A(Ipv4Addr::new(10, 0, 0, 9)));
    let (key, public) = ecdsa_key(23);
    let forged = rrsig_rec(
        &key,
        &public,
        "test",
        RecordType::A.0,
        std::slice::from_ref(&address),
    );
    let (root, anchor) = spawn_signed_test_zone(
        PORT,
        ["127.0.0.42", "127.0.0.43"],
        SignAlgorithm::default(),
        &[],
        &[address, forged],
    );
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let answer = rec.resolve(&host, RecordType::A).expect("해석 성공");
    assert_eq!(answer.header.rcode, ResponseCode::ServFail.0);
    assert!(!answer.header.authentic_data);
}

#[test]
fn dnssec_secure_chain_sets_ad_and_bogus_servfails() {
    const PORT: u16 = 5400;
    let name = |text: &str| Name::from_str(text).unwrap();
    let address = RData::A(Ipv4Addr::new(10, 0, 0, 9));
    let alias = RData::Cname(name("host.test"));
    let (root_server, root_anchor) = spawn_signed_test_zone(
        PORT,
        ["127.0.0.30", "127.0.0.31"],
        SignAlgorithm::default(),
        &[
            Record::new(name("host.test"), 3600, address),
            Record::new(name("alias.test"), 3600, alias),
        ],
        &[],
    );

    let rec = Recursor::new(vec![root_server], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![root_anchor]);
    let resp = rec
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::A)
        .expect("해석 성공");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(resp.header.authentic_data, "검증된 답은 AD=1");
    assert_eq!(
        resp.answers
            .iter()
            .filter(|r| r.rtype == RecordType::A)
            .count(),
        1
    );

    let nodata = rec
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::AAAA)
        .expect("NODATA 해석");
    assert_eq!(nodata.header.rcode, ResponseCode::NoError.0);
    assert!(nodata.answers.is_empty());
    assert!(nodata.header.authentic_data, "보안 NODATA는 AD=1");

    let cname = rec
        .resolve(&Name::from_str("alias.test").unwrap(), RecordType::A)
        .expect("CNAME 체인 해석");
    assert_eq!(cname.header.rcode, ResponseCode::NoError.0);
    assert!(
        cname
            .answers
            .iter()
            .any(|r| matches!(r.rdata, RData::Cname(_))),
        "CNAME 레코드 포함"
    );
    assert!(
        cname
            .answers
            .iter()
            .any(|r| matches!(&r.rdata, RData::A(ip) if *ip == Ipv4Addr::new(10, 0, 0, 9))),
        "최종 A 레코드 포함"
    );
    assert!(
        cname.header.authentic_data,
        "전부 secure한 CNAME 체인은 AD=1"
    );
    assert!(cname.answers.iter().any(|record| {
        record
            .name
            .eq_ignore_case(&Name::from_str("alias.test").unwrap())
            && onetdns_dnssec::Rrsig::from_record(record)
                .is_some_and(|signature| signature.type_covered == RecordType::CNAME.0)
    }));
    assert!(cname.answers.iter().any(|record| {
        record
            .name
            .eq_ignore_case(&Name::from_str("host.test").unwrap())
            && onetdns_dnssec::Rrsig::from_record(record)
                .is_some_and(|signature| signature.type_covered == RecordType::A.0)
    }));
}

#[test]
fn a_chain_from_another_anchor_is_bogus_unless_told_to_pass_it() {
    const PORT: u16 = 5495;
    let host = Name::from_str("host.test").unwrap();
    let address = RData::A(Ipv4Addr::new(10, 0, 0, 9));
    let (root, _) = spawn_signed_test_zone(
        PORT,
        ["127.0.0.172", "127.0.0.173"],
        SignAlgorithm::default(),
        &[Record::new(host.clone(), 3600, address.clone())],
        &[],
    );
    let other = SignedZone::new(".", 12, &[]).ds;
    for (permissive, ignore_cd, cd, passed) in [
        (false, true, false, false),
        (false, true, true, false),
        (false, false, false, false),
        (false, false, true, true),
        (true, true, false, true),
    ] {
        let rec = Recursor::new(vec![root], AMPLE)
            .with_port(PORT)
            .with_test_loopback()
            .with_trust_anchors(vec![other.clone()])
            .with_dnssec_permissive(permissive)
            .with_ignore_cd(ignore_cd);
        for qtype in [RecordType::A, RecordType::AAAA] {
            let case =
                format!("permissive {permissive}, ignore_cd {ignore_cd}, CD {cd}, {qtype:?}");
            let answer = rec.resolve_query(&host, qtype, cd).unwrap().message;
            assert!(!answer.header.authentic_data, "{case}");
            let served = answer.answers.iter().any(|record| record.rdata == address);
            assert_eq!(served, passed && qtype == RecordType::A, "{case}");
            let edns = answer.edns.clone();
            let ede = edns.and_then(|edns| edns.ede().map(|(code, _)| code));
            let told = if passed {
                (ResponseCode::NoError.0, None)
            } else {
                (ResponseCode::ServFail.0, Some(ede_code::DNSSEC_BOGUS))
            };
            assert_eq!((answer.header.rcode, ede), told, "{case}");
        }
    }
}

const UNSIGNED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 5);

fn spawn_unsigned_delegation(
    port: u16,
    [root_ip, zone_ip]: [&str; 2],
) -> (SocketAddr, onetdns_dnssec::Ds, [Arc<AtomicUsize>; 2]) {
    let signed = SignedZone::new(".", 21, &[]);
    let anchor = signed.ds.clone();
    let asked: [Arc<AtomicUsize>; 2] = Default::default();
    let [root_asked, keys_asked] = asked.clone();
    let glue = zone_ip.parse().unwrap();
    let root = spawn_server(root_ip, port, move |req| {
        root_asked.fetch_add(1, Ordering::SeqCst);
        match req.asked().qtype {
            RecordType::DNSKEY => signed.answer(req),
            _ => referral(req, "insecure.test", "ns.insecure.test", glue),
        }
    });
    spawn_server(zone_ip, port, move |req| {
        let q = req.asked();
        if q.qtype == RecordType::DNSKEY {
            keys_asked.fetch_add(1, Ordering::SeqCst);
        }
        if q.qtype == RecordType::A && q.name.to_ascii_lower() == "host.insecure.test" {
            return a_answer(req, UNSIGNED);
        }
        let mut m = base(req);
        m.header.authoritative = true;
        m.authorities.push(soa("insecure.test"));
        m
    });
    (root, anchor, asked)
}

#[test]
fn unsigned_delegation_is_insecure_not_servfail() {
    const PORT: u16 = 5402;
    let (root, anchor, [root_asked, keys_asked]) =
        spawn_unsigned_delegation(PORT, ["127.0.0.40", "127.0.0.41"]);
    let rec = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let host = Name::from_str("host.insecure.test").unwrap();
    let resp = rec
        .resolve(&host, RecordType::A)
        .expect("비서명 영역도 해석 성공해야 함");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NoError.0,
        "비서명 답은 SERVFAIL 아님"
    );
    assert!(!resp.header.authentic_data, "비서명 = AD=0");
    assert_eq!(resp.answers.len(), 1);
    assert_eq!(resp.answers[0].rdata, RData::A(UNSIGNED));
    assert_eq!(
        keys_asked.load(Ordering::SeqCst),
        0,
        "서명 없는 위임 아래 영역의 키는 검증에 쓰이지 않으므로 묻지 않아야 함"
    );
    let zone = Name::from_str("insecure.test").unwrap();
    let anchors = rec.trust_anchors.load();
    let known = rec.zone_trust(&zone.canonical_key(), anchors.as_arc());
    assert!(
        known.is_some_and(|known| known.is_insecure()),
        "서명 없는 영역이라는 판정이 캐시에 남아야 함"
    );
    let start = rec.cached_walk_start(&host, RecordType::A, true);
    assert!(start.is_some_and(|start| start.zone.eq_ignore_case(&zone) && start.trust.is_some()));
    let root_before = root_asked.load(Ordering::SeqCst);
    let nodata = rec
        .resolve(&host, RecordType::AAAA)
        .expect("비서명 영역의 NODATA도 허용");
    assert_eq!(nodata.header.rcode, ResponseCode::NoError.0);
    assert!(!nodata.header.authentic_data);
    assert_eq!(
        root_asked.load(Ordering::SeqCst),
        root_before,
        "같은 비서명 영역의 다음 질의는 루트로 다시 가지 않아야 함"
    );
}

#[test]
fn a_strict_recursor_refuses_an_unproven_unsigned_delegation() {
    const PORT: u16 = 5496;
    let (root, anchor, _) = spawn_unsigned_delegation(PORT, ["127.0.0.174", "127.0.0.175"]);
    let strict = Recursor::new(vec![root], AMPLE)
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor])
        .with_dnssec_strict(true);
    let host = Name::from_str("host.insecure.test").unwrap();
    let answer = strict
        .resolve(&host, RecordType::A)
        .expect("DS 부재 증명 실패는 SERVFAIL 응답");
    assert_eq!(answer.header.rcode, ResponseCode::ServFail.0);
}

#[test]
/// RFC 9276 asks for EDE 27, which tells high iterations apart from a broken signature.
fn excessive_nsec3_iterations_report_their_own_ede() {
    let plain = bogus_servfail(
        &Asked::new(
            Name::from_str("bogus.example").unwrap(),
            RecordType::A,
            None,
        )
        .message(),
        ede_code::DNSSEC_BOGUS,
    );
    let excessive = bogus_servfail(
        &Asked::new(
            Name::from_str("bogus.example").unwrap(),
            RecordType::A,
            None,
        )
        .message(),
        ede_code::UNSUPPORTED_NSEC3_ITERATIONS,
    );

    let ede_of = |msg: &Message| msg.edns.as_ref().unwrap().ede().unwrap();
    assert_eq!(ede_of(&plain).0, ede_code::DNSSEC_BOGUS);
    assert_eq!(ede_of(&excessive).0, ede_code::UNSUPPORTED_NSEC3_ITERATIONS);
    assert_ne!(
        ede_of(&plain).1,
        ede_of(&excessive).1,
        "사유마다 다른 문구여야 운영자가 무엇을 고칠지 압니다"
    );
    assert_eq!(
        excessive.header.rcode,
        ResponseCode::ServFail.0,
        "rcode는 그대로 SERVFAIL입니다"
    );
}

#[test]
fn bogus_servfail_increments_observability_counter() {
    let global_before = validation_bogus_total();
    let before = BOGUS_ANSWERS.get();
    let template = Asked::new(
        Name::from_str("bogus.example").unwrap(),
        RecordType::A,
        None,
    )
    .message();
    let concurrent = template.clone();
    let noise = std::thread::spawn(move || {
        for _ in 0..32 {
            let _ = bogus_servfail(&concurrent, ede_code::DNSSEC_BOGUS);
        }
    });
    let sf = bogus_servfail(&template, ede_code::DNSSEC_BOGUS);
    noise.join().unwrap();
    assert_eq!(sf.header.rcode, ResponseCode::ServFail.0);
    assert!(
        validation_bogus_total() >= global_before.saturating_add(33),
        "동시 요청까지 전역 관측 카운터에 모두 기록되어야 함"
    );
    assert_eq!(
        BOGUS_ANSWERS.get(),
        before + 1,
        "검증 실패 SERVFAIL은 이 요청의 관측 카운터를 한 번 올려야 함"
    );
}
