use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use onetdns_proto::RData;

use crate::exchange::make_query;
use crate::keys::ZoneTrust;
use crate::response::{is_authoritative_negative, sanitize_terminal_response, Terminal};
use crate::testing::{base, dnskey_rec, ecdsa_key, nsec_rec, rrsig_rec, spawn_server};

#[test]
fn rrsig_query_is_insecure_not_bogus() {
    let rec = Recursor::new(vec![], Duration::from_secs(1));
    let qname = Name::from_str("host.test").unwrap();
    let mut resp = Message::query(1, qname.clone(), RecordType::RRSIG);
    resp.header.response = true;
    let (status, _) = rec.validate_terminal(
        &qname,
        RecordType::RRSIG,
        Terminal::Answer,
        &resp,
        &[],
        Instant::now() + Duration::from_secs(1),
    );
    assert!(
        matches!(status, SecurityStatus::Insecure),
        "qtype=RRSIG는 Insecure여야 한다(Bogus 아님): {status:?}"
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
    rec.validated_keys_store(
        apex.canonical_key(),
        ZoneTrust::Secure(Arc::from(vec![key.clone()])),
        anchors,
        300,
    );
    let chain = [ZoneStep {
        zone: apex.clone(),
        servers: vec![],
        ns_names: vec![],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_nsec_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds_nsec3_rrsigs: vec![],
        ds: vec![],
        start_trust: None,
    }];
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
        rec.validate_terminal(
            &qname,
            RecordType::AAAA,
            Terminal::Denial,
            &response,
            &chain,
            Instant::now() + Duration::from_secs(1),
        )
        .0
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
    let chain = [ZoneStep {
        zone: apex.clone(),
        servers: vec![],
        ns_names: vec![],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_nsec_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds_nsec3_rrsigs: vec![],
        ds: vec![],
        start_trust: None,
    }];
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
#[expect(clippy::too_many_lines)]
fn validated_denial_carries_only_the_proven_records() {
    let (signing_key, key) = ecdsa_key(81);
    let (attacker_key, attacker_pub) = ecdsa_key(82);
    let apex = Name::from_str("test").unwrap();
    let qname = Name::from_str("host.test").unwrap();
    let recursor = Recursor::new(vec![], Duration::from_secs(1));
    let chain = [ZoneStep {
        zone: apex.clone(),
        servers: vec![],
        ns_names: vec![],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_nsec_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds_nsec3_rrsigs: vec![],
        ds: vec![],
        start_trust: None,
    }];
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
    let chain = [ZoneStep {
        zone: apex,
        servers: vec![],
        ns_names: vec![],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_nsec_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds_nsec3_rrsigs: vec![],
        ds: vec![],
        start_trust: None,
    }];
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
        verdict(7),
        SecurityStatus::Secure,
        "8회째의 정상 서명은 검증해야 한다"
    );
    assert_eq!(
        verdict(8),
        SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS),
        "후보마다 예산을 초기화해 9회째를 검증하면 KeyTrap 상한이 무의미하다"
    );
}

#[test]
fn denial_rrsets_share_one_response_verification_budget() {
    let (signing_key, key) = ecdsa_key(66);
    let apex = Name::from_str("test").unwrap();
    let qname = Name::from_str("host.test").unwrap();
    let chain = [ZoneStep {
        zone: apex.clone(),
        servers: vec![],
        ns_names: vec![],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_nsec_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds_nsec3_rrsigs: vec![],
        ds: vec![],
        start_trust: None,
    }];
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
    let mut other_soa = soa.clone();
    let RData::Soa(other) = &mut other_soa.rdata else {
        unreachable!()
    };
    other.serial = 2;
    let invalid_soa_sig = rrsig_rec(
        &signing_key,
        &key,
        "test",
        RecordType::SOA.0,
        std::slice::from_ref(&other_soa),
    );
    let valid_soa_sig = rrsig_rec(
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
    let recursor = Recursor::new(vec![], Duration::from_secs(1));
    let verdict = |invalid_count| {
        let mut response = Message::default();
        response.authorities.push(soa.clone());
        response
            .authorities
            .extend(std::iter::repeat_n(invalid_soa_sig.clone(), invalid_count));
        response.authorities.push(valid_soa_sig.clone());
        response.authorities.push(nsec.clone());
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
        verdict(6),
        SecurityStatus::Secure,
        "SOA 7회와 NSEC 1회는 응답 예산 안에서 검증해야 한다"
    );
    assert_eq!(
        verdict(7),
        SecurityStatus::Bogus(ede_code::DNSSEC_BOGUS),
        "SOA가 예산을 소진한 뒤 NSEC에서 새 예산을 만들면 응답 전체 상한이 아니다"
    );
}

#[test]
fn a_secure_any_answer_keeps_only_the_rrsets_that_validated() {
    let (signing_key, key) = ecdsa_key(66);
    let apex = Name::from_str("test").unwrap();
    let chain = [ZoneStep {
        zone: apex.clone(),
        servers: vec![],
        ns_names: vec![],
        ds_records: vec![],
        ds_rrsigs: vec![],
        ds_nsec_records: vec![],
        ds_nsec_rrsigs: vec![],
        ds_nsec3_records: vec![],
        ds_nsec3_rrsigs: vec![],
        ds: vec![],
        start_trust: None,
    }];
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
        4,
        "검증한 RRset 과 그 서명만 남아야 합니다"
    );
    assert!(
        !validated
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::DS),
        "위 영역의 DS 가 검증 없이 남았습니다"
    );
}

/// More RRsets than one response's verification budget covers.
#[cfg(unix)]
const ANY_RRSETS: u16 = 9;

#[cfg(unix)]
fn spawn_signed_hierarchy(
    port: u16,
    root_ip: &str,
    child_ip: &str,
    forge_leaf_answer: bool,
) -> (SocketAddr, onetdns_dnssec::Ds) {
    let (sk_root, k_root) = ecdsa_key(21);
    let (sk_test, k_test) = ecdsa_key(22);
    let (sk_evil, k_evil) = ecdsa_key(23);

    let root_owner = Name::from_str(".").unwrap();
    let test_owner = Name::from_str("test").unwrap();
    let root_anchor = onetdns_dnssec::Ds::from_dnskey(&k_root, &root_owner, 2).unwrap();
    let test_ds = onetdns_dnssec::Ds::from_dnskey(&k_test, &test_owner, 2).unwrap();
    let test_ds_rec = Record::new(test_owner, 3600, RData::Unknown(43, test_ds.rdata_bytes()));

    let child_glue: Ipv4Addr = child_ip.parse().unwrap();
    {
        let (sk, k) = (sk_root.clone(), k_root.clone());
        let ds_rec = test_ds_rec.clone();
        spawn_server(root_ip, port, move |req| {
            let q = req.questions.first().unwrap().clone();
            let mut m = base(req);
            if q.qtype == RecordType::DNSKEY && q.name.is_root() {
                m.header.authoritative = true;
                let dk = dnskey_rec(".", &k);
                let sig = rrsig_rec(&sk, &k, ".", RecordType::DNSKEY.0, &[dk.clone()]);
                m.answers.push(dk);
                m.answers.push(sig);
            } else {
                m.authorities.push(Record::new(
                    Name::from_str("test").unwrap(),
                    3600,
                    RData::Ns(Name::from_str("ns.test").unwrap()),
                ));
                m.authorities.push(ds_rec.clone());
                m.authorities
                    .push(rrsig_rec(&sk, &k, ".", RecordType::DS.0, &[ds_rec.clone()]));
                m.additionals.push(Record::new(
                    Name::from_str("ns.test").unwrap(),
                    3600,
                    RData::A(child_glue),
                ));
            }
            m
        });
    }
    {
        let (sk, k) = (sk_test.clone(), k_test.clone());
        let (sk_bad, k_bad) = (sk_evil.clone(), k_evil.clone());
        spawn_server(child_ip, port, move |req| {
            let q = req.questions.first().unwrap().clone();
            let mut m = base(req);
            m.header.authoritative = true;
            if q.qtype == RecordType::DNSKEY && q.name.to_ascii_lower() == "test" {
                let dk = dnskey_rec("test", &k);
                let sig = rrsig_rec(&sk, &k, "test", RecordType::DNSKEY.0, &[dk.clone()]);
                m.answers.push(dk);
                m.answers.push(sig);
            } else if q.name.to_ascii_lower() == "host.test" && q.qtype == RecordType::A {
                let a = Record::new(
                    Name::from_str("host.test").unwrap(),
                    3600,
                    RData::A(Ipv4Addr::new(10, 0, 0, 9)),
                );

                let sig = if forge_leaf_answer {
                    rrsig_rec(&sk_bad, &k_bad, "test", RecordType::A.0, &[a.clone()])
                } else {
                    rrsig_rec(&sk, &k, "test", RecordType::A.0, &[a.clone()])
                };
                m.answers.push(a);
                m.answers.push(sig);
            } else if q.name.to_ascii_lower() == "host.test" && q.qtype == RecordType::ANY {
                for offset in 0..ANY_RRSETS {
                    let record = Record::new(
                        q.name.clone(),
                        3600,
                        RData::Unknown(65280 + offset, vec![offset as u8]),
                    );
                    let sig = rrsig_rec(
                        &sk,
                        &k,
                        "test",
                        record.rtype.0,
                        std::slice::from_ref(&record),
                    );
                    m.answers.push(record);
                    m.answers.push(sig);
                }
            }
            m
        });
    }
    let root_server = SocketAddr::new(IpAddr::V4(root_ip.parse().unwrap()), port);
    (root_server, root_anchor)
}

#[cfg(unix)]
#[test]
fn any_keeps_the_rrsets_that_validated_on_both_paths() {
    use crate::reactor::{Completion, Reactor, ReactorConfig, SubmitOutcome};

    let (root_server, anchor) = spawn_signed_hierarchy(5435, "127.0.0.46", "127.0.0.47", false);
    let rec = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(5435)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let qname = Name::from_str("host.test").unwrap();
    let check = |path: &str, msg: &Message| {
        assert_eq!(
            msg.header.rcode,
            ResponseCode::NoError.0,
            "{path}: 서명된 ANY 답을 거부했습니다"
        );
        assert!(
            msg.header.authentic_data,
            "{path}: 검증한 ANY 답에 AD 가 없습니다"
        );
        let signatures = msg
            .answers
            .iter()
            .filter(|record| record.rtype == RecordType::RRSIG)
            .count();
        let rrsets = msg.answers.len() - signatures;
        assert!(
            0 < rrsets && rrsets < usize::from(ANY_RRSETS),
            "{path}: 예산이 닿지 않은 RRset 을 남겼습니다: {rrsets}"
        );
        assert_eq!(
            rrsets, signatures,
            "{path}: 남긴 RRset 마다 그 서명만 남아야 합니다"
        );
    };

    let mut lane = Reactor::new(ReactorConfig::default());
    assert!(matches!(
        lane.submit(
            &rec,
            qname.clone(),
            RecordType::ANY,
            1,
            Instant::now(),
            false
        ),
        SubmitOutcome::Accepted
    ));
    let Some(Completion::Answer(_, msg)) = crate::testing::drive_lane(&mut lane, &rec) else {
        panic!("레인이 ANY 답을 완결하지 못했습니다");
    };
    check("레인", &msg);

    let sync = rec.resolve(&qname, RecordType::ANY).expect("동기 해석");
    check("동기 경로", &sync);
}

#[cfg(unix)]
#[test]
fn reactor_lane_validates_dnssec_without_blocking_fetch() {
    use crate::reactor::{Completion, Reactor, ReactorConfig, SubmitOutcome};

    let (root_server, anchor) = spawn_signed_hierarchy(5410, "127.0.0.40", "127.0.0.41", false);
    let rec = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(5410)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let qname = Name::from_str("host.test").unwrap();

    let mut cold = Reactor::new(ReactorConfig::default());
    assert!(matches!(
        cold.submit(&rec, qname.clone(), RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));
    let Some(Completion::Answer(token, msg)) = crate::testing::drive_lane(&mut cold, &rec) else {
        panic!("레인이 DNSKEY를 스스로 모아 완결해야 한다");
    };
    assert_eq!(token, 1);
    assert_eq!(msg.header.rcode, ResponseCode::NoError.0);
    assert!(msg.header.authentic_data, "레인이 검증한 답은 AD=1");
    assert_eq!(
        msg.answers
            .iter()
            .filter(|r| r.rtype == RecordType::A)
            .count(),
        1
    );

    let sync = rec.resolve(&qname, RecordType::A).expect("동기 해석");
    assert_eq!(sync.header.authentic_data, msg.header.authentic_data);
    assert_eq!(sync.header.rcode, msg.header.rcode);
}

#[cfg(unix)]
#[test]
fn reactor_lane_servfails_forged_signature() {
    use crate::reactor::{Completion, Reactor, ReactorConfig, SubmitOutcome};

    let (root_server, anchor) = spawn_signed_hierarchy(5411, "127.0.0.42", "127.0.0.43", true);
    let rec = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(5411)
        .with_test_loopback()
        .with_trust_anchors(vec![anchor]);
    let qname = Name::from_str("host.test").unwrap();

    let sync = rec.resolve(&qname, RecordType::A).expect("동기 해석 시도");
    assert_eq!(
        sync.header.rcode,
        ResponseCode::ServFail.0,
        "동기 경로: 위조 서명은 SERVFAIL"
    );

    let mut warm = Reactor::new(ReactorConfig::default());
    assert!(matches!(
        warm.submit(&rec, qname, RecordType::A, 1, Instant::now(), false),
        SubmitOutcome::Accepted
    ));

    match crate::testing::drive_lane(&mut warm, &rec) {
        Some(Completion::Answer(_, msg)) => {
            assert_eq!(
                msg.header.rcode,
                ResponseCode::ServFail.0,
                "레인이 위조 서명을 통과시켰다: AD={}, answers={}",
                msg.header.authentic_data,
                msg.answers.len()
            );
            assert!(!msg.header.authentic_data);
        }
        Some(Completion::Retry(_)) => {
            panic!("레인이 판정하지 않고 넘겼다. 이 테스트가 검증 경로를 지나지 않는다")
        }
        Some(Completion::Fail(..)) => panic!("해석 자체가 실패했다"),
        None => panic!("완료 통지가 없다"),
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn dnssec_secure_chain_sets_ad_and_bogus_servfails() {
    const PORT: u16 = 5400;
    let (sk_root, k_root) = ecdsa_key(11);
    let (sk_test, k_test) = ecdsa_key(12);

    let root_owner = Name::from_str(".").unwrap();
    let test_owner = Name::from_str("test").unwrap();
    let root_anchor = onetdns_dnssec::Ds::from_dnskey(&k_root, &root_owner, 2).unwrap();
    let test_ds = onetdns_dnssec::Ds::from_dnskey(&k_test, &test_owner, 2).unwrap();
    let test_ds_rec = Record::new(test_owner, 3600, RData::Unknown(43, test_ds.rdata_bytes()));

    {
        let (sk, k) = (sk_root.clone(), k_root.clone());
        let ds_rec = test_ds_rec.clone();
        spawn_server("127.0.0.30", PORT, move |req| {
            let q = req.questions.first().unwrap().clone();
            let mut m = base(req);
            if q.qtype == RecordType::DNSKEY && q.name.is_root() {
                m.header.authoritative = true;
                let dk = dnskey_rec(".", &k);
                let sig = rrsig_rec(&sk, &k, ".", RecordType::DNSKEY.0, &[dk.clone()]);
                m.answers.push(dk);
                m.answers.push(sig);
            } else {
                m.authorities.push(Record::new(
                    Name::from_str("test").unwrap(),
                    3600,
                    RData::Ns(Name::from_str("ns.test").unwrap()),
                ));
                m.authorities.push(ds_rec.clone());
                m.authorities
                    .push(rrsig_rec(&sk, &k, ".", RecordType::DS.0, &[ds_rec.clone()]));
                m.additionals.push(Record::new(
                    Name::from_str("ns.test").unwrap(),
                    3600,
                    RData::A(Ipv4Addr::new(127, 0, 0, 31)),
                ));
            }
            m
        });
    }

    {
        let (sk, k) = (sk_test.clone(), k_test.clone());
        spawn_server("127.0.0.31", PORT, move |req| {
            let q = req.questions.first().unwrap().clone();
            let mut m = base(req);
            m.header.authoritative = true;
            if q.qtype == RecordType::DNSKEY && q.name.to_ascii_lower() == "test" {
                let dk = dnskey_rec("test", &k);
                let sig = rrsig_rec(&sk, &k, "test", RecordType::DNSKEY.0, &[dk.clone()]);
                m.answers.push(dk);
                m.answers.push(sig);
            } else if q.name.to_ascii_lower() == "host.test" && q.qtype == RecordType::A {
                let a = Record::new(
                    Name::from_str("host.test").unwrap(),
                    3600,
                    RData::A(Ipv4Addr::new(10, 0, 0, 9)),
                );
                let sig = rrsig_rec(&sk, &k, "test", RecordType::A.0, &[a.clone()]);
                m.answers.push(a);
                m.answers.push(sig);
            } else if q.name.to_ascii_lower() == "alias.test" {
                let cn = Record::new(
                    Name::from_str("alias.test").unwrap(),
                    3600,
                    RData::Cname(Name::from_str("host.test").unwrap()),
                );
                let sig = rrsig_rec(&sk, &k, "test", RecordType::CNAME.0, &[cn.clone()]);
                m.answers.push(cn);
                m.answers.push(sig);
            } else if q.name.to_ascii_lower() == "host.test" {
                let soa = Record::new(
                    Name::from_str("test").unwrap(),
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
                let soa_sig = rrsig_rec(&sk, &k, "test", RecordType::SOA.0, &[soa.clone()]);
                let ns = nsec_rec("host.test", "z.test", &[1, 46, 47]);
                let sig = rrsig_rec(&sk, &k, "test", RecordType::NSEC.0, &[ns.clone()]);
                m.authorities.push(soa);
                m.authorities.push(soa_sig);
                m.authorities.push(ns);
                m.authorities.push(sig);
            }
            m
        });
    }

    let root_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 30)), PORT);

    let rec = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![root_anchor.clone()]);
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

    let wrong_anchor =
        onetdns_dnssec::Ds::from_dnskey(&k_test, &Name::from_str(".").unwrap(), 2).unwrap();
    let rec_bad = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![wrong_anchor]);
    let resp2 = rec_bad
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::A)
        .expect("해석 시도");
    assert_eq!(
        resp2.header.rcode,
        ResponseCode::ServFail.0,
        "bogus는 SERVFAIL"
    );
    assert!(!resp2.header.authentic_data);

    let opt = resp2.opt().expect("bogus 응답에 OPT");
    let (code, _) = Edns::from_record(opt).unwrap().ede().expect("EDE");
    assert_eq!(code, ede_code::DNSSEC_BOGUS);

    let bogus_nodata = rec_bad
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::AAAA)
        .expect("bogus NODATA도 DNS 응답으로 반환");
    assert_eq!(
        bogus_nodata.header.rcode,
        ResponseCode::ServFail.0,
        "DNSSEC 음성 증명 실패도 strict 플래그와 무관하게 fail-closed"
    );
    assert!(!bogus_nodata.header.authentic_data);

    let bad_anchor2 =
        onetdns_dnssec::Ds::from_dnskey(&k_test, &Name::from_str(".").unwrap(), 2).unwrap();
    let rec_perm = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![bad_anchor2])
        .with_dnssec_permissive(true);
    let resp_perm = rec_perm
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::A)
        .expect("permissive 해석");
    assert_eq!(
        resp_perm.header.rcode,
        ResponseCode::NoError.0,
        "permissive: bogus여도 SERVFAIL 아님"
    );
    assert!(!resp_perm.header.authentic_data, "permissive: AD=0");
    assert!(
        resp_perm
            .answers
            .iter()
            .any(|r| matches!(r.rdata, RData::A(_))),
        "permissive: 데이터 반환"
    );
    let permissive_nodata = rec_perm
        .resolve(&Name::from_str("host.test").unwrap(), RecordType::AAAA)
        .expect("permissive NODATA");
    assert_eq!(permissive_nodata.header.rcode, ResponseCode::NoError.0);
    assert!(!permissive_nodata.header.authentic_data);

    let bad3 = onetdns_dnssec::Ds::from_dnskey(&k_test, &Name::from_str(".").unwrap(), 2).unwrap();
    let rec_cd = Arc::new(
        Recursor::new(vec![root_server], Duration::from_secs(2))
            .with_port(PORT)
            .with_test_loopback()
            .with_trust_anchors(vec![bad3])
            .with_ignore_cd(false),
    );
    let n = Name::from_str("host.test").unwrap();

    let r_cd1 = rec_cd
        .resolve_with_ns_cd(&n, RecordType::A, true)
        .expect("cd 해석")
        .0;
    assert_eq!(
        r_cd1.header.rcode,
        ResponseCode::NoError.0,
        "CD honor: 데이터"
    );
    assert!(!r_cd1.header.authentic_data, "CD honor: AD=0");

    let r_cd0 = rec_cd
        .resolve_with_ns_cd(&n, RecordType::A, false)
        .expect("cd0 해석")
        .0;
    assert_eq!(
        r_cd0.header.rcode,
        ResponseCode::ServFail.0,
        "CD=0: bogus SERVFAIL"
    );

    let bad4 = onetdns_dnssec::Ds::from_dnskey(&k_test, &Name::from_str(".").unwrap(), 2).unwrap();
    let rec_ign = Arc::new(
        Recursor::new(vec![root_server], Duration::from_secs(2))
            .with_port(PORT)
            .with_test_loopback()
            .with_trust_anchors(vec![bad4]),
    );
    let r_ign = rec_ign
        .resolve_with_ns_cd(&n, RecordType::A, true)
        .expect("ign 해석")
        .0;
    assert_eq!(
        r_ign.header.rcode,
        ResponseCode::ServFail.0,
        "ignore_cd=true: CD 무시 SERVFAIL"
    );
}

#[test]
/// That verdict must be cached; otherwise the zone's next query cannot start from the cached
/// delegation and walks from the root again.
#[expect(clippy::too_many_lines)]
fn unsigned_delegation_is_insecure_not_servfail() {
    const PORT: u16 = 5402;
    let (sk_root, k_root) = ecdsa_key(21);
    let root_owner = Name::from_str(".").unwrap();
    let root_anchor = onetdns_dnssec::Ds::from_dnskey(&k_root, &root_owner, 2).unwrap();
    let root_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    {
        let (sk, k) = (sk_root.clone(), k_root.clone());
        let root_queries = root_queries.clone();
        spawn_server("127.0.0.40", PORT, move |req| {
            root_queries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let q = req.questions.first().unwrap().clone();
            let mut m = base(req);
            if q.qtype == RecordType::DNSKEY && q.name.is_root() {
                m.header.authoritative = true;
                let dk = dnskey_rec(".", &k);
                let sig = rrsig_rec(&sk, &k, ".", RecordType::DNSKEY.0, &[dk.clone()]);
                m.answers.push(dk);
                m.answers.push(sig);
            } else {
                m.authorities.push(Record::new(
                    Name::from_str("insecure.test").unwrap(),
                    3600,
                    RData::Ns(Name::from_str("ns.insecure.test").unwrap()),
                ));
                m.additionals.push(Record::new(
                    Name::from_str("ns.insecure.test").unwrap(),
                    3600,
                    RData::A(Ipv4Addr::new(127, 0, 0, 41)),
                ));
            }
            m
        });
    }

    let child_key_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let key_queries = child_key_queries.clone();
    spawn_server("127.0.0.41", PORT, move |req| {
        let q = req.questions.first().unwrap().clone();
        if q.qtype == RecordType::DNSKEY {
            key_queries.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let mut m = base(req);
        m.header.authoritative = true;
        if q.name.to_ascii_lower() == "host.insecure.test" && q.qtype == RecordType::A {
            m.answers.push(Record::new(
                Name::from_str("host.insecure.test").unwrap(),
                3600,
                RData::A(Ipv4Addr::new(203, 0, 113, 5)),
            ));
        } else {
            m.authorities.push(Record::new(
                Name::from_str("insecure.test").unwrap(),
                300,
                RData::soa(onetdns_proto::Soa {
                    mname: Name::from_str("ns.insecure.test").unwrap(),
                    rname: Name::from_str("hostmaster.insecure.test").unwrap(),
                    serial: 1,
                    refresh: 300,
                    retry: 60,
                    expire: 3600,
                    minimum: 60,
                }),
            ));
        }
        m
    });

    let root_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 40)), PORT);
    let rec = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![root_anchor.clone()]);
    let resp = rec
        .resolve(
            &Name::from_str("host.insecure.test").unwrap(),
            RecordType::A,
        )
        .expect("비서명 영역도 해석 성공해야 함");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NoError.0,
        "비서명 답은 SERVFAIL 아님"
    );
    assert!(!resp.header.authentic_data, "비서명 = AD=0");
    assert!(
        resp.answers
            .iter()
            .any(|r| matches!(&r.rdata, RData::A(ip) if *ip == Ipv4Addr::new(203, 0, 113, 5))),
        "비서명 A 답이 그대로 전달됨"
    );
    assert_eq!(
        child_key_queries.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "서명 없는 위임 아래 영역의 키는 검증에 쓰이지 않으므로 묻지 않아야 함"
    );
    let insecure_zone = Name::from_str("insecure.test").unwrap();
    assert!(
        matches!(
            rec.validated_keys_cached(
                &insecure_zone.canonical_key(),
                rec.trust_anchors.load().as_arc()
            ),
            Some(ZoneTrust::Insecure)
        ),
        "서명 없는 영역이라는 판정이 캐시에 남아야 함"
    );
    assert!(rec
        .cached_walk_start(
            &Name::from_str("host.insecure.test").unwrap(),
            RecordType::A,
            true
        )
        .is_some_and(|start| start.zone.eq_ignore_case(&insecure_zone) && start.trust.is_some()));
    let root_before = root_queries.load(std::sync::atomic::Ordering::SeqCst);
    let nodata = rec
        .resolve(
            &Name::from_str("host.insecure.test").unwrap(),
            RecordType::AAAA,
        )
        .expect("비서명 영역의 NODATA도 허용");
    assert_eq!(nodata.header.rcode, ResponseCode::NoError.0);
    assert!(!nodata.header.authentic_data);
    assert_eq!(
        root_queries.load(std::sync::atomic::Ordering::SeqCst),
        root_before,
        "같은 비서명 영역의 다음 질의는 루트로 다시 가지 않아야 함"
    );

    let strict = Recursor::new(vec![root_server], Duration::from_secs(2))
        .with_port(PORT)
        .with_test_loopback()
        .with_trust_anchors(vec![root_anchor])
        .with_dnssec_strict(true);
    let stripped_ds = strict
        .resolve(
            &Name::from_str("host.insecure.test").unwrap(),
            RecordType::A,
        )
        .expect("DS 부재 증명 실패는 SERVFAIL 응답");
    assert_eq!(stripped_ds.header.rcode, ResponseCode::ServFail.0);
}

#[test]
/// RFC 9276 asks for EDE 27 when many NSEC3 iterations lead to insecure or SERVFAIL. A broken
/// signature (EDE 6) and a refused computation call for different action: the first is a broken
/// zone, the second needs lower parameters. Both are SERVFAIL, so checking the rcode alone
/// cannot tell them apart.
fn excessive_nsec3_iterations_report_their_own_ede() {
    let plain = bogus_servfail(
        &make_query(
            &Name::from_str("bogus.example").unwrap(),
            RecordType::A,
            false,
        ),
        ede_code::DNSSEC_BOGUS,
    );
    let excessive = bogus_servfail(
        &make_query(
            &Name::from_str("bogus.example").unwrap(),
            RecordType::A,
            false,
        ),
        ede_code::UNSUPPORTED_NSEC3_ITERATIONS,
    );

    let ede_of = |msg: &Message| {
        Edns::from_record(msg.opt().expect("OPT"))
            .expect("EDNS")
            .ede()
            .expect("EDE")
    };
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
    let before = test_thread_validation_bogus_total();
    let template = make_query(
        &Name::from_str("bogus.example").unwrap(),
        RecordType::A,
        false,
    );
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
        test_thread_validation_bogus_total(),
        before + 1,
        "검증 실패 SERVFAIL은 이 요청의 관측 카운터를 한 번 올려야 함"
    );
}
