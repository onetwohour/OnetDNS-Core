use super::*;
use crate::resolver::layers::testing::*;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use onetdns_proto::{Edns, Message, Name, RData, Record, RecordType, ResponseCode};

use crate::native::Resolver;

#[test]
fn authority_layer_refers_below_root_delegation_without_hitting_backend() {
    let root_text = "$TTL 3600\n. IN SOA ns.root. host.root. 1 3600 900 604800 3600\n. IN NS ns.root.\nns.root. IN A 127.0.1.1\ntest. IN NS ns.test.\nns.test. IN A 127.0.2.1\n";
    let zone = onetdns_authority::parse_zone(root_text, ".").unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([zone]);
    let store = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(zs)));
    let backend = Mock::new(9, 2);
    let layer = AuthorityLayer::new(backend.clone() as Arc<dyn Resolver>, store);

    let q = Message::query(7, Name::from_str("a00.z0007.test").unwrap(), RecordType::A);
    let resp = layer.resolve(&q).expect("리퍼럴 응답");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NoError.0,
        "SERVFAIL이 아님"
    );
    assert!(!resp.header.authoritative);
    assert!(resp.answers.is_empty());
    assert!(resp
        .authorities
        .iter()
        .any(|a| matches!(&a.rdata, RData::Ns(t) if t.eq_ignore_case(&Name::from_str("ns.test").unwrap()))));
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        0,
        "위임은 백엔드로 넘기지 않고 권한 리퍼럴로 응답"
    );
}

#[test]
/// A large zone must not fall back to a linear scan.
fn indexed_denial_lookup_handles_ten_thousand_node_chain() {
    const NODES: usize = 10_000;
    let unsigned = onetdns_authority::parse_zone(
        "$ORIGIN sec.test.\n@ 60 IN SOA ns.sec.test. hostmaster.sec.test. 1 60 60 3600 60\n@ 60 IN NS ns.sec.test.\nns 60 IN A 192.0.2.1\n",
        "sec.test",
    )
    .unwrap();
    let mut records = unsigned.axfr_records();
    records.pop();

    let owners: Vec<String> = std::iter::once("sec.test".to_string())
        .chain((0..NODES).map(|index| format!("n{index:05}.sec.test")))
        .collect();
    for index in 0..owners.len() {
        records.push(nsec_record(
            &owners[index],
            &owners[(index + 1) % owners.len()],
            &[RecordType::NSEC.0],
        ));
    }
    let zone = onetdns_authority::Zone::from_records(records).unwrap();

    let missing = Name::from_str("n05000a.sec.test").unwrap();
    let proof = indexed_nsec_proof(&zone, &missing, true);
    assert!(proof.iter().any(|record| {
        record
            .name
            .eq_ignore_case(&Name::from_str("n05000.sec.test").unwrap())
    }));
    assert!(proof.len() <= missing.num_labels(), "proof={}", proof.len());

    let existing = Name::from_str("n05000.sec.test").unwrap();
    let nodata = indexed_nsec_proof(&zone, &existing, false);
    assert_eq!(nodata.len(), 1);
    assert!(nodata[0].name.eq_ignore_case(&existing));
}

#[test]
#[expect(clippy::too_many_lines)]
fn signed_authority_serves_validatable_dnssec() {
    use onetdns_dnssec::sign::{sign_zone, ZoneSigner};

    let zone_text = "$ORIGIN sec.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\nwww IN A 10.0.0.2\nweb IN HTTPS 0 svc.sec.test.\nsvc IN HTTPS 1 . port=443\nsvc IN A 10.0.0.3\nold IN DNAME target.sec.test.\nwww.target IN A 10.0.0.4\nalias-nodata IN CNAME target-nodata\ntarget-nodata IN AAAA 2001:db8::1\nalias-nx IN CNAME missing\n";
    let unsigned = onetdns_authority::parse_zone(zone_text, "sec.test").unwrap();
    let signer = ZoneSigner::generate(Name::from_str("sec.test").unwrap(), [9u8; 32]);
    let now = 1_700_000_000u64;
    let mut recs = unsigned.axfr_records();
    recs.pop();
    let signed = onetdns_authority::Zone::from_records(sign_zone(&recs, &signer, now)).unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([signed]);
    let store = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(zs)));
    let layer = AuthorityLayer::new(Mock::new(9, 0) as Arc<dyn Resolver>, store);

    let do_query = |name: &str, qtype: RecordType| -> Message {
        let mut q = Message::query(7, Name::from_str(name).unwrap(), qtype);
        q.additionals.push(
            Edns {
                dnssec_ok: true,
                ..Default::default()
            }
            .try_to_record()
            .unwrap(),
        );
        q
    };

    let resp = layer
        .resolve(&do_query("www.sec.test", RecordType::A))
        .unwrap();
    let rrset: Vec<Record> = resp
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::A)
        .cloned()
        .collect();
    let sigs: Vec<onetdns_dnssec::Rrsig> = resp
        .answers
        .iter()
        .filter(|r| r.rtype.0 == 46)
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .collect();
    assert!(!rrset.is_empty() && !sigs.is_empty(), "A+RRSIG 부착");
    onetdns_dnssec::validate_rrset(&rrset, &sigs, &[signer.dnskey()], now as u32)
        .expect("서빙된 양성 응답 검증");

    let binding = layer
        .resolve(&do_query("web.sec.test", RecordType::HTTPS))
        .unwrap();
    for covered in [RecordType::HTTPS, RecordType::A] {
        let rrset: Vec<Record> = binding
            .additionals
            .iter()
            .filter(|record| {
                record
                    .name
                    .eq_ignore_case(&Name::from_str("svc.sec.test").unwrap())
                    && record.rtype == covered
            })
            .cloned()
            .collect();
        let signatures: Vec<onetdns_dnssec::Rrsig> = binding
            .additionals
            .iter()
            .filter_map(onetdns_dnssec::Rrsig::from_record)
            .filter(|signature| signature.type_covered == covered.0)
            .collect();
        assert!(!rrset.is_empty() && !signatures.is_empty());
        onetdns_dnssec::validate_rrset(&rrset, &signatures, &[signer.dnskey()], now as u32)
            .expect("Additional service-binding RRset RRSIG 검증");
    }

    let dname = layer
        .resolve(&do_query("www.old.sec.test", RecordType::A))
        .unwrap();
    assert!(dname
        .answers
        .iter()
        .any(|record| record.rtype == RecordType::DNAME));
    assert!(dname.answers.iter().any(|record| {
        record
            .name
            .eq_ignore_case(&Name::from_str("www.target.sec.test").unwrap())
            && record.rtype == RecordType::A
    }));
    assert!(dname.answers.iter().any(|record| {
        record
            .name
            .eq_ignore_case(&Name::from_str("old.sec.test").unwrap())
            && onetdns_dnssec::Rrsig::from_record(record)
                .is_some_and(|signature| signature.type_covered == RecordType::DNAME.0)
    }));
    assert!(dname.answers.iter().any(|record| {
        record
            .name
            .eq_ignore_case(&Name::from_str("www.target.sec.test").unwrap())
            && onetdns_dnssec::Rrsig::from_record(record)
                .is_some_and(|signature| signature.type_covered == RecordType::A.0)
    }));
    assert!(!dname.answers.iter().any(|record| {
        record
            .name
            .eq_ignore_case(&Name::from_str("www.old.sec.test").unwrap())
            && onetdns_dnssec::Rrsig::from_record(record)
                .is_some_and(|signature| signature.type_covered == RecordType::CNAME.0)
    }));

    let cname_nodata = layer
        .resolve(&do_query("alias-nodata.sec.test", RecordType::A))
        .unwrap();
    assert_eq!(cname_nodata.header.rcode, ResponseCode::NoError.0);
    let cname_nodata_proof: Vec<Record> = cname_nodata
        .authorities
        .iter()
        .filter(|record| record.rtype == RecordType::NSEC)
        .cloned()
        .collect();
    assert!(
        onetdns_dnssec::prove_nodata(
            &cname_nodata_proof,
            &Name::from_str("target-nodata.sec.test").unwrap(),
            RecordType::A.0,
        ),
        "CNAME terminal NODATA를 증명하는 NSEC가 필요합니다"
    );

    let cname_nxdomain = layer
        .resolve(&do_query("alias-nx.sec.test", RecordType::A))
        .unwrap();
    assert_eq!(cname_nxdomain.header.rcode, ResponseCode::NXDomain.0);
    let cname_nxdomain_proof: Vec<Record> = cname_nxdomain
        .authorities
        .iter()
        .filter(|record| record.rtype == RecordType::NSEC)
        .cloned()
        .collect();
    assert!(
        onetdns_dnssec::prove_name_nonexistent(
            &cname_nxdomain_proof,
            &Name::from_str("missing.sec.test").unwrap(),
        ),
        "CNAME terminal NXDOMAIN은 최종 대상의 부재를 증명해야 합니다"
    );

    let resp = layer
        .resolve(&do_query("nope.sec.test", RecordType::A))
        .unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NXDomain.0);
    let nsecs: Vec<Record> = resp
        .authorities
        .iter()
        .filter(|r| r.rtype.0 == 47)
        .cloned()
        .collect();
    assert!(!nsecs.is_empty(), "NSEC 부착");
    assert!(
        onetdns_dnssec::prove_name_nonexistent(&nsecs, &Name::from_str("nope.sec.test").unwrap()),
        "서빙된 NXDOMAIN 부재증명 검증"
    );

    let nsec_sigs: Vec<onetdns_dnssec::Rrsig> = resp
        .authorities
        .iter()
        .filter(|r| r.rtype.0 == 46)
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .filter(|s| s.type_covered == 47)
        .collect();
    assert!(!nsec_sigs.is_empty(), "RRSIG(NSEC) 부착");
    let one_nsec: Vec<Record> = nsecs
        .iter()
        .filter(|r| r.name.eq_ignore_case(&nsecs[0].name))
        .cloned()
        .collect();
    onetdns_dnssec::validate_rrset(&one_nsec, &nsec_sigs, &[signer.dnskey()], now as u32)
        .expect("NSEC RRSIG 검증");

    let resp = layer
        .resolve(&Message::query(
            8,
            Name::from_str("www.sec.test").unwrap(),
            RecordType::A,
        ))
        .unwrap();
    assert!(
        resp.answers.iter().all(|r| r.rtype.0 != 46),
        "DO=0 → RRSIG 없음"
    );
}

#[test]
/// An ML-DSA-44 signature does not fit a UDP answer: the client gets TC and nothing partial,
/// and over TCP the whole answer, which validates.
fn a_post_quantum_signed_answer_moves_to_tcp() {
    use onetdns_dnssec::sign::{sign_zone, SignAlgorithm, ZoneSigner};

    let zone_text = "$ORIGIN pq.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\nwww IN A 10.0.0.2\n";
    let unsigned = onetdns_authority::parse_zone(zone_text, "pq.test").unwrap();
    let signer = ZoneSigner::generate_with(
        Name::from_str("pq.test").unwrap(),
        [23u8; 32],
        SignAlgorithm::MlDsa44,
    );
    let now = 1_700_000_000u64;
    let mut recs = unsigned.axfr_records();
    recs.pop();
    let signed = onetdns_authority::Zone::from_records(sign_zone(&recs, &signer, now)).unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([signed]);
    let store = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(zs)));
    let layer = AuthorityLayer::new(Mock::new(9, 0) as Arc<dyn Resolver>, store);

    for (owner, qtype) in [
        ("www.pq.test", RecordType::A),
        ("pq.test", RecordType::DNSKEY),
    ] {
        let mut query = Message::query(7, Name::from_str(owner).unwrap(), qtype);
        query.additionals.push(
            Edns {
                udp_payload: onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD,
                dnssec_ok: true,
                ..Default::default()
            }
            .try_to_record()
            .unwrap(),
        );
        let full = layer.resolve(&query).unwrap();

        let mut writer = onetdns_proto::Writer::with_limit(onetdns_runtime::SERVER_UDP_MAX);
        let udp =
            Message::parse(onetdns_runtime::encode_limited(&query, &full, &mut writer)).unwrap();
        assert!(
            udp.header.truncated && udp.answers.is_empty(),
            "{owner}: UDP 는 TC 와 빈 답"
        );

        let tcp = Message::parse(&full.try_encode().unwrap()).unwrap();
        let rrset: Vec<Record> = tcp
            .answers
            .iter()
            .filter(|r| r.rtype == qtype)
            .cloned()
            .collect();
        let sigs: Vec<onetdns_dnssec::Rrsig> = tcp
            .answers
            .iter()
            .filter_map(onetdns_dnssec::Rrsig::from_record)
            .collect();
        assert!(!sigs.is_empty() && sigs.iter().all(|s| s.algorithm == 18));
        onetdns_dnssec::validate_rrset(&rrset, &sigs, &[signer.dnskey()], now as u32)
            .expect("TCP 로 받은 답 검증");
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn signed_authority_proves_wildcard_and_empty_nonterminal_answers() {
    use onetdns_dnssec::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};

    let zone_text = "$ORIGIN sec.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n*.wild IN A 10.0.0.2\nleaf.empty IN A 10.0.0.3\nalias-nodata IN CNAME target-nodata\ntarget-nodata IN AAAA 2001:db8::1\nalias-nx IN CNAME missing\n";
    let unsigned = onetdns_authority::parse_zone(zone_text, "sec.test").unwrap();
    let signer = ZoneSigner::generate(Name::from_str("sec.test").unwrap(), [19u8; 32]);
    let now = 1_700_000_000u64;

    for mode in [
        DenialMode::Nsec,
        DenialMode::Nsec3(Nsec3Params {
            iterations: 0,
            salt: vec![0xab, 0xcd],
        }),
    ] {
        let mut records = unsigned.axfr_records();
        records.pop();
        let signed_records = sign_zone_with(&records, &signer, now, &mode);
        let signed = onetdns_authority::Zone::from_records(signed_records).unwrap();
        let zones = onetdns_authority::ZoneStore::from_iter([signed]);
        let layer = AuthorityLayer::new(
            Mock::new(9, 0) as Arc<dyn Resolver>,
            Arc::new(onetdns_core::SnapshotCell::new(Arc::new(zones))),
        );
        let query = |name: &str, qtype: RecordType| {
            let mut message = Message::query(7, Name::from_str(name).unwrap(), qtype);
            message.additionals.push(
                Edns {
                    dnssec_ok: true,
                    ..Default::default()
                }
                .try_to_record()
                .unwrap(),
            );
            message
        };
        let denial = |response: &Message| {
            response
                .authorities
                .iter()
                .filter(|record| {
                    record.rtype
                        == if matches!(&mode, DenialMode::Nsec) {
                            RecordType::NSEC
                        } else {
                            RecordType::NSEC3
                        }
                })
                .cloned()
                .collect::<Vec<_>>()
        };

        let wildcard_name = Name::from_str("host.wild.sec.test").unwrap();
        let positive = layer
            .resolve(&query("host.wild.sec.test", RecordType::A))
            .unwrap();
        assert!(positive
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::A));
        assert!(positive
            .answers
            .iter()
            .any(|record| record.rtype == RecordType::RRSIG));
        let positive_denial = denial(&positive);
        assert!(!positive_denial.is_empty());
        assert!(match &mode {
            DenialMode::Nsec =>
                onetdns_dnssec::prove_wildcard_expansion(&positive_denial, &wildcard_name, 3,),
            DenialMode::Nsec3(_) =>
                onetdns_dnssec::prove_wildcard_expansion_nsec3(&positive_denial, &wildcard_name, 3,),
        });

        let wildcard_nodata = layer
            .resolve(&query("host.wild.sec.test", RecordType::AAAA))
            .unwrap();
        let wildcard_proof = denial(&wildcard_nodata);
        assert!(match &mode {
            DenialMode::Nsec =>
                onetdns_dnssec::prove_nodata(&wildcard_proof, &wildcard_name, RecordType::AAAA.0,),
            DenialMode::Nsec3(_) => onetdns_dnssec::prove_nodata_nsec3(
                &wildcard_proof,
                &wildcard_name,
                RecordType::AAAA.0,
            ),
        });

        let empty_name = Name::from_str("empty.sec.test").unwrap();
        let empty_nodata = layer
            .resolve(&query("empty.sec.test", RecordType::AAAA))
            .unwrap();
        let empty_proof = denial(&empty_nodata);
        assert!(match &mode {
            DenialMode::Nsec =>
                onetdns_dnssec::prove_nodata(&empty_proof, &empty_name, RecordType::AAAA.0,),
            DenialMode::Nsec3(_) =>
                onetdns_dnssec::prove_nodata_nsec3(&empty_proof, &empty_name, RecordType::AAAA.0,),
        });

        let terminal_nodata_name = Name::from_str("target-nodata.sec.test").unwrap();
        let terminal_nodata = layer
            .resolve(&query("alias-nodata.sec.test", RecordType::A))
            .unwrap();
        let terminal_nodata_proof = denial(&terminal_nodata);
        assert!(match &mode {
            DenialMode::Nsec => onetdns_dnssec::prove_nodata(
                &terminal_nodata_proof,
                &terminal_nodata_name,
                RecordType::A.0,
            ),
            DenialMode::Nsec3(_) => onetdns_dnssec::prove_nodata_nsec3(
                &terminal_nodata_proof,
                &terminal_nodata_name,
                RecordType::A.0,
            ),
        });

        let missing_name = Name::from_str("missing.sec.test").unwrap();
        let terminal_nxdomain = layer
            .resolve(&query("alias-nx.sec.test", RecordType::A))
            .unwrap();
        let terminal_nxdomain_proof = denial(&terminal_nxdomain);
        assert!(match &mode {
            DenialMode::Nsec =>
                onetdns_dnssec::prove_name_nonexistent(&terminal_nxdomain_proof, &missing_name,),
            DenialMode::Nsec3(_) => onetdns_dnssec::prove_name_nonexistent_nsec3(
                &terminal_nxdomain_proof,
                &missing_name,
            ),
        });
    }
}

#[test]
/// A wildcard answer gets a proof that no closer name exists; one whose alias leads nowhere
/// gets a second, for the missing target.
fn a_signed_wildcard_answer_carries_each_proof_record_once() {
    use onetdns_dnssec::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};

    let zone_text = "$ORIGIN sec.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n*.wild IN A 10.0.0.2\n*.alias IN CNAME gone\n";
    let unsigned = onetdns_authority::parse_zone(zone_text, "sec.test").unwrap();
    let signer = ZoneSigner::generate(Name::from_str("sec.test").unwrap(), [19u8; 32]);
    let mut records = unsigned.axfr_records();
    records.pop();
    let nsec3 = DenialMode::Nsec3(Nsec3Params {
        iterations: 0,
        salt: vec![0xab, 0xcd],
    });
    for mode in [DenialMode::Nsec, nsec3] {
        let signed = sign_zone_with(&records, &signer, 1_700_000_000, &mode);
        let zones =
            onetdns_authority::ZoneStore::from_iter([onetdns_authority::Zone::from_records(
                signed,
            )
            .unwrap()]);
        let layer = AuthorityLayer::new(
            Mock::new(9, 0) as Arc<dyn Resolver>,
            Arc::new(onetdns_core::SnapshotCell::new(Arc::new(zones))),
        );
        for qname in ["host.wild.sec.test", "host.alias.sec.test"] {
            let mut query = Message::query(7, Name::from_str(qname).unwrap(), RecordType::A);
            let edns = Edns {
                dnssec_ok: true,
                ..Default::default()
            };
            query.additionals.push(edns.try_to_record().unwrap());
            let response = layer.resolve(&query).unwrap();
            let section = &response.authorities;
            assert!(
                !section.is_empty()
                    && (0..section.len()).all(|at| !section[..at].contains(&section[at])),
                "{qname} 의 증명에 같은 레코드가 두 번 들었습니다"
            );
        }
    }
}

#[test]
fn signed_delegation_serves_ds_and_its_signature() {
    use onetdns_dnssec::sign::{sign_zone, ZoneSigner};

    let zone_text = "$ORIGIN sec.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\nchild IN NS ns.child\nchild IN NS ns2.child\nns.child IN A 10.0.0.2\nns2.child IN A 10.0.0.3\nchild IN TYPE43 \\# 4 000d0200\nplain IN NS ns.plain\nns.plain IN A 10.0.0.4\n";
    let unsigned = onetdns_authority::parse_zone(zone_text, "sec.test").unwrap();
    let signer = ZoneSigner::generate(Name::from_str("sec.test").unwrap(), [12u8; 32]);
    let now = 1_700_000_000u64;
    let mut records = unsigned.axfr_records();
    records.pop();
    let signed = onetdns_authority::Zone::from_records(sign_zone(&records, &signer, now)).unwrap();
    let zones = onetdns_authority::ZoneStore::from_iter([signed]);
    let layer = AuthorityLayer::new(
        Mock::new(9, 0) as Arc<dyn Resolver>,
        Arc::new(onetdns_core::SnapshotCell::new(Arc::new(zones))),
    );

    let mut query = Message::query(
        7,
        Name::from_str("host.child.sec.test").unwrap(),
        RecordType::A,
    );
    query.additionals.push(
        Edns {
            dnssec_ok: true,
            ..Default::default()
        }
        .try_to_record()
        .unwrap(),
    );
    let referral = layer.resolve(&query).unwrap();
    assert!(!referral.header.authoritative);
    let ds: Vec<Record> = referral
        .authorities
        .iter()
        .filter(|record| record.rtype == RecordType::DS)
        .cloned()
        .collect();
    let signatures: Vec<onetdns_dnssec::Rrsig> = referral
        .authorities
        .iter()
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .filter(|signature| signature.type_covered == RecordType::DS.0)
        .collect();
    assert_eq!(ds.len(), 1);
    assert!(!signatures.is_empty());
    onetdns_dnssec::validate_rrset(&ds, &signatures, &[signer.dnskey()], now as u32)
        .expect("referral DS 서명 검증");
    assert_eq!(
        referral
            .authorities
            .iter()
            .filter_map(onetdns_dnssec::Rrsig::from_record)
            .filter(|signature| signature.type_covered == RecordType::NS.0)
            .count(),
        0,
        "부모 zone의 delegation NS RRset은 서명하지 않음"
    );
    assert!(!referral
        .authorities
        .iter()
        .any(|record| record.rtype == RecordType::NSEC));

    query.questions[0].name = Name::from_str("host.plain.sec.test").unwrap();
    query.questions[0].qtype = RecordType::A;
    let insecure_referral = layer.resolve(&query).unwrap();
    assert!(!insecure_referral.header.authoritative);
    assert!(!insecure_referral
        .authorities
        .iter()
        .any(|record| record.rtype == RecordType::DS));
    let denial: Vec<Record> = insecure_referral
        .authorities
        .iter()
        .filter(|record| record.rtype == RecordType::NSEC)
        .cloned()
        .collect();
    assert_eq!(denial.len(), 1, "위임점 DS 부재증명만 첨부");
    assert!(onetdns_dnssec::prove_nodata(
        &denial,
        &Name::from_str("plain.sec.test").unwrap(),
        RecordType::DS.0,
    ));
    let denial_signatures: Vec<onetdns_dnssec::Rrsig> = insecure_referral
        .authorities
        .iter()
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .filter(|signature| signature.type_covered == RecordType::NSEC.0)
        .collect();
    onetdns_dnssec::validate_rrset(&denial, &denial_signatures, &[signer.dnskey()], now as u32)
        .expect("insecure delegation NSEC 검증");

    query.questions[0].name = Name::from_str("child.sec.test").unwrap();
    query.questions[0].qtype = RecordType::DS;
    let direct = layer.resolve(&query).unwrap();
    assert!(direct.header.authoritative);
    assert!(direct
        .answers
        .iter()
        .any(|record| record.rtype == RecordType::DS));
    assert!(direct
        .answers
        .iter()
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .any(|signature| signature.type_covered == RecordType::DS.0));
}

#[test]
/// The RRSIG is re-owned to the query name but keeps the wildcard's label count, from which
/// validators rebuild the signed owner.
fn wildcard_answer_carries_reowned_rrsig() {
    use onetdns_dnssec::sign::{sign_zone, ZoneSigner};

    let zone_text = "$ORIGIN sec.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n*.w IN A 10.0.0.77\n";
    let unsigned = onetdns_authority::parse_zone(zone_text, "sec.test").unwrap();
    let signer = ZoneSigner::generate(Name::from_str("sec.test").unwrap(), [11u8; 32]);
    let now = 1_700_000_000u64;
    let mut recs = unsigned.axfr_records();
    recs.pop();
    let signed = onetdns_authority::Zone::from_records(sign_zone(&recs, &signer, now)).unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([signed]);
    let store = Arc::new(onetdns_core::SnapshotCell::new(Arc::new(zs)));
    let layer = AuthorityLayer::new(Mock::new(9, 0) as Arc<dyn Resolver>, store);

    let mut q = Message::query(7, Name::from_str("abc.w.sec.test").unwrap(), RecordType::A);
    q.additionals.push(
        Edns {
            dnssec_ok: true,
            ..Default::default()
        }
        .try_to_record()
        .unwrap(),
    );
    let resp = layer.resolve(&q).unwrap();

    let rrset: Vec<Record> = resp
        .answers
        .iter()
        .filter(|r| r.rtype == RecordType::A)
        .cloned()
        .collect();
    assert!(!rrset.is_empty(), "합성 A 답");
    let sigs: Vec<onetdns_dnssec::Rrsig> = resp
        .answers
        .iter()
        .filter(|r| r.rtype.0 == 46 && r.name.eq_ignore_case(&rrset[0].name))
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .collect();
    assert!(!sigs.is_empty(), "와일드카드 RRSIG 재부착");
    assert!(sigs[0].labels < 4, "labels 필드 < qname 라벨 수(확장 신호)");
    onetdns_dnssec::validate_rrset(&rrset, &sigs, &[signer.dnskey()], now as u32)
        .expect("와일드카드 합성 답 검증(검증기의 owner_for_signing 재구성)");

    assert!(
        resp.authorities.iter().any(|r| r.rtype.0 == 47),
        "qname 부재 NSEC 부착"
    );
}

#[test]
/// RFC 4035: an alias whose target a wildcard answers proves the target's name, not the
/// question's.
fn a_wildcard_answer_behind_an_alias_proves_its_own_name() {
    use onetdns_dnssec::sign::{sign_zone_with, DenialMode, Nsec3Params, ZoneSigner};

    let unsigned = onetdns_authority::parse_zone(
        "$ORIGIN sec.test.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n*.wild IN A 10.0.0.2\nalias IN CNAME host.wild\n",
        "sec.test",
    )
    .unwrap();
    let signer = ZoneSigner::generate(Name::from_str("sec.test").unwrap(), [19u8; 32]);
    let target = Name::from_str("host.wild.sec.test").unwrap();
    let modes = [
        ("NSEC", DenialMode::Nsec),
        (
            "NSEC3",
            DenialMode::Nsec3(Nsec3Params {
                iterations: 0,
                salt: vec![0xab],
            }),
        ),
    ];
    for (label, mode) in modes {
        let mut records = unsigned.axfr_records();
        records.pop();
        let signed = onetdns_authority::Zone::from_records(sign_zone_with(
            &records,
            &signer,
            1_700_000_000,
            &mode,
        ))
        .unwrap();
        let layer = AuthorityLayer::new(
            Mock::new(9, 0) as Arc<dyn Resolver>,
            Arc::new(onetdns_core::SnapshotCell::new(Arc::new(
                onetdns_authority::ZoneStore::from_iter([signed]),
            ))),
        );
        let mut query = Message::query(7, Name::from_str("alias.sec.test").unwrap(), RecordType::A);
        query.additionals.push(
            Edns {
                dnssec_ok: true,
                ..Default::default()
            }
            .try_to_record()
            .unwrap(),
        );
        let answer = layer.resolve(&query).unwrap();
        assert!(
            answer
                .answers
                .iter()
                .any(|r| r.rtype == RecordType::A && r.name.eq_ignore_case(&target)),
            "{label}: 대조군이 무효입니다: 별칭이 와일드카드 답에 닿지 않았습니다"
        );
        let proof: Vec<Record> = answer
            .authorities
            .iter()
            .filter(|r| matches!(r.rtype, RecordType::NSEC | RecordType::NSEC3))
            .cloned()
            .collect();
        let proved = match &mode {
            DenialMode::Nsec => onetdns_dnssec::prove_wildcard_expansion(&proof, &target, 3),
            DenialMode::Nsec3(_) => {
                onetdns_dnssec::prove_wildcard_expansion_nsec3(&proof, &target, 3)
            }
        };
        assert!(
            proved,
            "{label}: 와일드카드가 만든 이름 자체를 증명해야 합니다"
        );
    }
}
