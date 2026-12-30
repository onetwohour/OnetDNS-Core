use super::reuse::REUSE_MIN_REMAINING;
use super::signer::{INCEPTION_SKEW, VALIDITY};
use super::*;
use std::net::Ipv4Addr;

use onetdns_proto::{DnsClass, Soa};

use crate::Rrsig;

fn n(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

fn zone_records() -> Vec<Record> {
    vec![
        Record {
            name: n("example.com"),
            rtype: RecordType::SOA,
            class: DnsClass::IN,
            ttl: 300,
            rdata: RData::soa(Soa {
                mname: n("ns1.example.com"),
                rname: n("admin.example.com"),
                serial: 1,
                refresh: 300,
                retry: 60,
                expire: 86_400,
                minimum: 60,
            }),
        },
        Record::new(n("example.com"), 300, RData::Ns(n("ns1.example.com"))),
        Record::new(
            n("ns1.example.com"),
            300,
            RData::A(Ipv4Addr::new(10, 0, 0, 1)),
        ),
        Record::new(
            n("www.example.com"),
            300,
            RData::A(Ipv4Addr::new(10, 0, 0, 2)),
        ),
    ]
}

#[test]
/// RFC 9077: an aggressive resolver would otherwise deny names for the whole MINIMUM after the SOA
/// itself expired.
fn denial_records_take_the_lower_of_the_soa_ttl_and_minimum() {
    let signer = ZoneSigner::generate(n("example.com"), [5u8; 32]);
    let nsec3 = DenialMode::Nsec3(Nsec3Params::default());
    for (soa_ttl, minimum) in [(900, 86_400), (86_400, 900)] {
        let mut records = zone_records();
        records[0].ttl = soa_ttl;
        let RData::Soa(soa) = &mut records[0].rdata else {
            unreachable!("첫 레코드는 SOA");
        };
        soa.minimum = minimum;
        for mode in [DenialMode::Nsec, nsec3.clone()] {
            let signed = sign_zone_with(&records, &signer, 1_700_000_000, &mode);
            let ttls: Vec<u32> = signed
                .iter()
                .filter(|record| matches!(record.rtype.0, 47 | 50))
                .map(|record| record.ttl)
                .collect();
            assert!(!ttls.is_empty(), "부정 응답 레코드가 없음");
            assert!(
                ttls.iter().all(|&ttl| ttl == 900),
                "SOA TTL {soa_ttl}, MINIMUM {minimum}: {ttls:?}"
            );
        }
    }
}

#[test]
fn keys_at_the_apex_take_the_soa_ttl() {
    let signer = ZoneSigner::generate_split(n("example.com"), [3u8; 32], [9u8; 32]);
    let mut records = zone_records();
    records[0].ttl = 900;
    let signed = sign_zone(&records, &signer, 1_700_000_000);
    for rtype in [48, 59, 60] {
        let ttls: Vec<u32> = signed
            .iter()
            .filter(|record| record.rtype.0 == rtype)
            .map(|record| record.ttl)
            .collect();
        assert!(
            !ttls.is_empty() && ttls.iter().all(|&ttl| ttl == 900),
            "타입 {rtype}: {ttls:?}"
        );
    }
}

#[test]
fn cds_cdnskey_published_and_signed() {
    let signer = ZoneSigner::generate_split(n("example.com"), [3u8; 32], [9u8; 32]);
    let now = 1_700_000_000u64;
    let signed = sign_zone(&zone_records(), &signer, now);
    let apex = n("example.com");

    let cds: Vec<&Record> = signed
        .iter()
        .filter(|r| r.rtype.0 == 59 && r.name.eq_ignore_case(&apex))
        .collect();
    let cdnskey: Vec<&Record> = signed
        .iter()
        .filter(|r| r.rtype.0 == 60 && r.name.eq_ignore_case(&apex))
        .collect();
    assert_eq!(cds.len(), 1, "CDS 1건");
    assert_eq!(cdnskey.len(), 1, "CDNSKEY 1건");

    let ds = signer.ds().unwrap();
    let ksk = signer.ksk_dnskey().unwrap();
    assert_eq!(cds[0].rdata, RData::Unknown(59, ds.rdata_bytes()));
    assert_eq!(cdnskey[0].rdata, RData::Unknown(60, ksk.rdata_bytes()));

    let covers = |tc: u16| {
        signed.iter().any(|r| {
            r.rtype.0 == 46
                && r.name.eq_ignore_case(&apex)
                && Rrsig::from_record(r)
                    .map(|s| s.type_covered == tc)
                    .unwrap_or(false)
        })
    };
    assert!(covers(59), "CDS RRSIG");
    assert!(covers(60), "CDNSKEY RRSIG");

    let resigned = sign_zone(&signed, &signer, now);
    assert_eq!(
        resigned.iter().filter(|r| r.rtype.0 == 59).count(),
        1,
        "재서명 CDS 1건"
    );
    assert_eq!(
        resigned.iter().filter(|r| r.rtype.0 == 60).count(),
        1,
        "재서명 CDNSKEY 1건"
    );
}

#[test]
fn pre_published_zsk_in_signed_dnskey_rrset() {
    let next_key = ZoneSigner::generate(n("example.com"), [88u8; 32]).dnskey();
    let signer = ZoneSigner::generate_split(n("example.com"), [3u8; 32], [9u8; 32])
        .with_published_keys(vec![next_key.clone()]);
    let now = 1_700_000_000u64;
    let signed = sign_zone(&zone_records(), &signer, now);
    let apex = n("example.com");

    let keyset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&apex) && r.rtype.0 == 48)
        .cloned()
        .collect();
    assert_eq!(keyset.len(), 3, "ZSK+KSK+차기ZSK");
    assert!(
        keyset
            .iter()
            .any(|r| r.rdata == RData::Unknown(48, next_key.rdata_bytes())),
        "차기 ZSK 게시"
    );

    let keysigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&apex) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == 48)
        .collect();
    let ksk = signer.ksk_dnskey().unwrap();
    crate::validate_rrset(&keyset, &keysigs, &[ksk], now as u32)
        .expect("DNSKEY 검증(차기 키 포함)");

    let next_tag = next_key.key_tag();
    assert!(
        !signed
            .iter()
            .filter(|r| r.rtype.0 == 46)
            .filter_map(Rrsig::from_record)
            .any(|s| s.key_tag == next_tag),
        "차기 ZSK는 서명에 미사용"
    );
}

#[test]
fn ed25519_signed_zone_validates_and_persists() {
    let signer = ZoneSigner::generate_with(n("example.com"), [31u8; 32], SignAlgorithm::Ed25519);
    let now = 1_700_000_000u64;
    assert_eq!(signer.algorithm(), SignAlgorithm::Ed25519);
    assert_eq!(signer.dnskey().algorithm, 15);
    assert_eq!(
        signer.dnskey().public_key.len(),
        32,
        "Ed25519 공개 키는 32옥텟입니다"
    );

    let signed = sign_zone(&zone_records(), &signer, now);
    let rrset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype == RecordType::A)
        .cloned()
        .collect();
    let sigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == RecordType::A.0)
        .collect();
    assert!(sigs.iter().all(|s| s.algorithm == 15));
    crate::validate_rrset(&rrset, &sigs, &[signer.dnskey()], now as u32)
        .expect("알고리즘 15 서명이 이 서버의 검증기를 통과해야 합니다");

    // The DNSKEY RRset must validate too, or the chain of trust breaks.
    let keyset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("example.com")) && r.rtype.0 == 48)
        .cloned()
        .collect();
    let keysigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == 48)
        .collect();
    crate::validate_rrset(&keyset, &keysigs, &[signer.dnskey()], now as u32)
        .expect("DNSKEY RRset 자기 서명도 검증되어야 합니다");
    assert!(signer.ds().is_some(), "부모에 올릴 DS가 나와야 합니다");

    // The key must survive a restart through PEM.
    let pem = signer.to_pkcs8_pem().expect("Ed25519 PEM 내보내기");
    let restored = ZoneSigner::from_pkcs8_pem(&pem, n("example.com")).expect("Ed25519 PEM 읽기");
    assert_eq!(restored.algorithm(), SignAlgorithm::Ed25519);
    assert_eq!(restored.dnskey().public_key, signer.dnskey().public_key);
    assert_eq!(restored.dnskey().key_tag(), signer.dnskey().key_tag());

    // A stored key says which algorithm it is.
    let p256_pem = ZoneSigner::generate(n("example.com"), [7u8; 32])
        .to_pkcs8_pem()
        .expect("P-256 PEM");
    let back = ZoneSigner::from_pkcs8_pem(&p256_pem, n("example.com")).expect("P-256 PEM 읽기");
    assert_eq!(back.algorithm(), SignAlgorithm::EcdsaP256);
    assert_eq!(back.dnskey().algorithm, 13);
}

#[test]
fn ml_dsa_44_signed_zone_validates_and_persists() {
    let signer = ZoneSigner::generate_with(n("example.com"), [37u8; 32], SignAlgorithm::MlDsa44);
    let now = 1_700_000_000u64;
    assert_eq!(signer.dnskey().algorithm, 18);
    assert_eq!(
        signer.dnskey().public_key.len(),
        1312,
        "ML-DSA-44 공개 키는 1312옥텟입니다"
    );

    let signed = sign_zone(&zone_records(), &signer, now);
    for (owner, covered) in [
        ("www.example.com", RecordType::A),
        ("example.com", RecordType::DNSKEY),
    ] {
        let rrset: Vec<Record> = signed
            .iter()
            .filter(|r| r.name.eq_ignore_case(&n(owner)) && r.rtype == covered)
            .cloned()
            .collect();
        let sigs: Vec<Rrsig> = signed
            .iter()
            .filter(|r| r.name.eq_ignore_case(&n(owner)) && r.rtype.0 == 46)
            .filter_map(Rrsig::from_record)
            .filter(|s| s.type_covered == covered.0)
            .collect();
        assert!(sigs
            .iter()
            .all(|s| s.algorithm == 18 && s.signature.len() == 2420));
        crate::validate_rrset(&rrset, &sigs, &[signer.dnskey()], now as u32)
            .expect("알고리즘 18 서명이 이 서버의 검증기를 통과해야 합니다");
    }
    let ds = signer.ds().expect("부모에 올릴 DS가 나와야 합니다");
    crate::verify_ds(&ds, &signer.dnskey(), &n("example.com")).expect("DS 가 키와 맞아야 합니다");

    let rrset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype == RecordType::A)
        .cloned()
        .collect();
    assert_ne!(
        signer.sign_rrset(&rrset, now).unwrap().rdata,
        signer.sign_rrset(&rrset, now).unwrap().rdata,
        "같은 데이터의 서명도 매번 새 난수로 만들어야 합니다"
    );

    let pem = signer.to_pkcs8_pem().expect("ML-DSA-44 PEM 내보내기");
    let restored = ZoneSigner::from_pkcs8_pem(&pem, n("example.com")).expect("ML-DSA-44 PEM 읽기");
    assert_eq!(restored.algorithm(), SignAlgorithm::MlDsa44);
    assert_eq!(restored.dnskey(), signer.dnskey());
}

/// An ML-DSA-44 private key in one of the RFC 9881 choices.
fn ml_dsa_44_pkcs8_pem(choice: &[u8], oid: &str, parameters: bool) -> String {
    use p256::pkcs8::der::asn1::{AnyRef, OctetStringRef};
    use p256::pkcs8::{
        AlgorithmIdentifierRef, LineEnding, ObjectIdentifier, PrivateKeyInfoRef, SecretDocument,
    };
    let algorithm = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new(oid).unwrap(),
        parameters: parameters.then_some(AnyRef::NULL),
    };
    let info = PrivateKeyInfoRef::new(algorithm, OctetStringRef::new(choice).unwrap());
    SecretDocument::encode_msg(&info)
        .unwrap()
        .to_pem("PRIVATE KEY", LineEnding::LF)
        .unwrap()
        .to_string()
}

#[test]
/// The key is saved as the RFC 9881 seed alone, the form OpenSSL reads, in a PKCS#8 wrapper naming
/// ML-DSA-44 without parameters. Which RFC 9881 forms load is `onetdns_core::ml_dsa`'s to decide.
fn ml_dsa_44_keys_are_saved_as_their_seed() {
    use p256::pkcs8::SecretDocument;
    const ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
    let seed = [43u8; 32];
    let signer = ZoneSigner::generate_with(n("example.com"), seed, SignAlgorithm::MlDsa44);
    let load = |pem: &str| ZoneSigner::from_pkcs8_pem(pem, n("example.com")).map(|s| s.dnskey());

    let alone = [&[0x80, 0x20][..], &seed].concat();
    let expanded = [&[0x04, 0x82, 0x0a, 0x00][..], &[0u8; 2560]].concat();
    let saved = signer.to_pkcs8_pem().unwrap();
    assert_eq!(
        SecretDocument::from_pem(&saved).unwrap().1.as_bytes(),
        SecretDocument::from_pem(&ml_dsa_44_pkcs8_pem(&alone, ML_DSA_44, false))
            .unwrap()
            .1
            .as_bytes(),
        "키는 시드만 담은 형식으로 저장해야 합니다"
    );
    assert_eq!(
        load(&saved),
        Some(signer.dnskey()),
        "저장한 키는 같은 키로 읽어야 합니다"
    );
    for (pem, why) in [
        (
            ml_dsa_44_pkcs8_pem(&expanded, ML_DSA_44, false),
            "시드가 없는 키는 거부해야 합니다",
        ),
        (
            ml_dsa_44_pkcs8_pem(&alone[..alone.len() - 1], ML_DSA_44, false),
            "잘린 키는 거부해야 합니다",
        ),
        (
            ml_dsa_44_pkcs8_pem(&alone, ML_DSA_44, true),
            "매개변수가 붙은 키는 거부해야 합니다",
        ),
        (
            ml_dsa_44_pkcs8_pem(&alone, "2.16.840.1.101.3.4.3.18", false),
            "다른 매개변수 집합의 키는 거부해야 합니다",
        ),
    ] {
        assert_eq!(load(&pem), None, "{why}");
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn resigning_reuses_only_what_is_still_valid_and_unchanged() {
    use std::net::Ipv4Addr;

    let signer = ZoneSigner::generate(n("example.com"), [11u8; 32]);
    let now = 1_700_000_000u64;
    let mut records = zone_records();
    for index in 0..64 {
        records.push(Record::new(
            n(&format!("h{index:03}.example.com")),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, (index % 250 + 1) as u8)),
        ));
    }
    let first = sign_zone(&records, &signer, now);

    // With no change every signature is reused, byte for byte.
    let again = sign_zone_reusing(&records, &signer, now + 60, &DenialMode::Nsec, &first);
    assert_eq!(
        again.new_signatures, 0,
        "내용이 그대로면 새로 서명한 RRset 이 없어야 합니다"
    );
    let again = again.records;
    let sigs = |zone: &[Record]| -> Vec<Vec<u8>> {
        let mut v: Vec<Vec<u8>> = zone
            .iter()
            .filter(|r| r.rtype.0 == 46)
            .filter_map(|r| Rrsig::from_record(r).map(|s| s.signature))
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        sigs(&first),
        sigs(&again),
        "내용이 그대로면 지난 서명을 그대로 써야 합니다"
    );

    // Changing one address re-signs only that RRset.
    let mut changed = records.clone();
    for record in &mut changed {
        if record.name.eq_ignore_case(&n("h007.example.com")) {
            record.rdata = RData::A(Ipv4Addr::new(203, 0, 113, 9));
        }
    }
    let after = sign_zone_reusing(&changed, &signer, now + 60, &DenialMode::Nsec, &first);
    assert_eq!(
        after.new_signatures, 1,
        "바뀐 RRset 하나만 새로 서명해야 합니다"
    );
    let after = after.records;
    let target_sig = |zone: &[Record]| -> Option<Vec<u8>> {
        zone.iter()
            .filter(|r| r.name.eq_ignore_case(&n("h007.example.com")) && r.rtype.0 == 46)
            .filter_map(Rrsig::from_record)
            .find(|s| s.type_covered == RecordType::A.0)
            .map(|s| s.signature)
    };
    assert_ne!(
        target_sig(&first),
        target_sig(&after),
        "바뀐 RRset은 새로 서명해야 합니다"
    );
    let untouched = |zone: &[Record]| -> Option<Vec<u8>> {
        zone.iter()
            .filter(|r| r.name.eq_ignore_case(&n("h008.example.com")) && r.rtype.0 == 46)
            .filter_map(Rrsig::from_record)
            .find(|s| s.type_covered == RecordType::A.0)
            .map(|s| s.signature)
    };
    assert_eq!(
        untouched(&first),
        untouched(&after),
        "안 바뀐 이웃은 지난 서명을 유지해야 합니다"
    );
    // Reused signatures must still validate.
    let rrset: Vec<Record> = after
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("h008.example.com")) && r.rtype == RecordType::A)
        .cloned()
        .collect();
    let rrsigs: Vec<Rrsig> = after
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("h008.example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == RecordType::A.0)
        .collect();
    crate::validate_rrset(&rrset, &rrsigs, &[signer.dnskey()], (now + 60) as u32)
        .expect("물려받은 서명도 검증되어야 합니다");

    // No reuse close to expiry.
    let late = now + VALIDITY - REUSE_MIN_REMAINING / 2;
    let refreshed = sign_zone_reusing(&records, &signer, late, &DenialMode::Nsec, &first).records;
    assert_ne!(
        sigs(&first),
        sigs(&refreshed),
        "만료가 가까운 서명은 새로 만들어야 합니다"
    );

    // No reuse across keys.
    let other = ZoneSigner::generate(n("example.com"), [22u8; 32]);
    let foreign = sign_zone_reusing(&records, &other, now + 60, &DenialMode::Nsec, &first).records;
    assert_ne!(
        sigs(&first),
        sigs(&foreign),
        "다른 키가 만든 서명을 물려받으면 안 됩니다"
    );
    let foreign_rrset: Vec<Record> = foreign
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("h008.example.com")) && r.rtype == RecordType::A)
        .cloned()
        .collect();
    let foreign_sigs: Vec<Rrsig> = foreign
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("h008.example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == RecordType::A.0)
        .collect();
    crate::validate_rrset(
        &foreign_rrset,
        &foreign_sigs,
        &[other.dnskey()],
        (now + 60) as u32,
    )
    .expect("새 키로 다시 서명한 결과가 그 키로 검증되어야 합니다");
}

#[test]
/// A digest left over from before the signing, or from before an edit, fails the zone at every
/// server that checks it.
fn signing_brings_the_zone_digest_up_to_date() {
    let apex = n("example.com");
    let signer = ZoneSigner::generate(apex.clone(), [23u8; 32]);
    let now = 1_700_000_000u64;
    let mut records = zone_records();
    let mut stale = 1u32.to_be_bytes().to_vec();
    stale.extend_from_slice(&[1, 1]);
    stale.extend_from_slice(&[0; 48]);
    records.push(Record::new(
        apex.clone(),
        300,
        RData::Unknown(crate::ZONEMD_TYPE, stale),
    ));
    let serial = records
        .iter()
        .find_map(|record| match &record.rdata {
            RData::Soa(soa) => Some(soa.serial),
            _ => None,
        })
        .unwrap();
    let digest_signed = |zone: &[Record]| {
        let at_apex = |record: &&Record| record.name.eq_ignore_case(&apex);
        let digests: Vec<Record> = zone
            .iter()
            .filter(at_apex)
            .filter(|record| record.rtype.0 == crate::ZONEMD_TYPE)
            .cloned()
            .collect();
        let signatures: Vec<Rrsig> = zone
            .iter()
            .filter(at_apex)
            .filter_map(Rrsig::from_record)
            .filter(|signature| signature.type_covered == crate::ZONEMD_TYPE)
            .collect();
        assert_eq!((digests.len(), signatures.len()), (1, 1));
        crate::validate_rrset(&digests, &signatures, &[signer.dnskey()], now as u32).is_ok()
            && crate::verify_zonemd(zone, &apex, serial) == crate::ZonemdResult::Verified
    };

    let first = sign_zone_reusing(&records, &signer, now, &DenialMode::Nsec, &[]);
    assert!(digest_signed(&first.records));
    let again = sign_zone_reusing(&records, &signer, now, &DenialMode::Nsec, &first.records);
    assert_eq!(
        again.new_signatures, 0,
        "그대로인 다이제스트를 새로 서명했습니다"
    );

    records.push(Record::new(
        n("www.example.com"),
        60,
        RData::Txt(vec![b"new".to_vec()]),
    ));
    let edited = sign_zone_reusing(&records, &signer, now, &DenialMode::Nsec, &first.records);
    assert!(digest_signed(&edited.records));
}

#[test]
/// An added record may come with another TTL than the rest of its RRset.
fn an_rrset_is_signed_under_the_one_ttl_it_is_served_with() {
    let signer = ZoneSigner::generate(n("example.com"), [24u8; 32]);
    let mut records = zone_records();
    for (ttl, text) in [(300, "one"), (60, "two")] {
        records.push(Record::new(
            n("mixed.example.com"),
            ttl,
            RData::Txt(vec![text.as_bytes().to_vec()]),
        ));
    }
    let signed = sign_zone(&records, &signer, 1_700_000_000);
    let ttls: Vec<u32> = signed
        .iter()
        .filter(|record| record.name.eq_ignore_case(&n("mixed.example.com")))
        .filter(|record| match Rrsig::from_record(record) {
            Some(signature) => signature.type_covered == RecordType::TXT.0,
            None => record.rtype == RecordType::TXT,
        })
        .map(|record| record.ttl)
        .collect();
    assert_eq!(ttls, [60, 60, 60]);
}

#[test]
fn parallel_signing_matches_the_sequential_order_and_signs_everything() {
    use std::net::Ipv4Addr;

    // Large enough to cross the parallel threshold.
    let owners = PARALLEL_SIGN_MIN_RRSETS * 4;
    let signer = ZoneSigner::generate(n("example.com"), [9u8; 32]);
    let now = 1_700_000_000u64;
    let mut records = zone_records();
    for index in 0..owners {
        records.push(Record::new(
            n(&format!("h{index:05}.example.com")),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, (index % 250 + 1) as u8)),
        ));
    }

    let signed = sign_zone(&records, &signer, now);
    assert!(
        signed.iter().filter(|r| r.rtype.0 == 46).count() > PARALLEL_SIGN_MIN_RRSETS,
        "병렬 경로를 실제로 태우는 크기여야 합니다"
    );

    // Signatures follow the sorted RRset order whatever the core count.
    let sig_keys: Vec<(Vec<Vec<u8>>, u16)> = signed
        .iter()
        .filter(|r| r.rtype.0 == 46)
        .filter_map(|r| Rrsig::from_record(r).map(|s| (canonical_key(&r.name), s.type_covered)))
        .collect();
    let mut sorted = sig_keys.clone();
    sorted.sort();
    assert_eq!(sig_keys, sorted, "서명이 정규 순서를 벗어났습니다");

    // No RRset may be left unsigned.
    let mut unsigned: Vec<String> = Vec::new();
    let signed_set: std::collections::HashSet<(Vec<Vec<u8>>, u16)> = sig_keys.into_iter().collect();
    for record in signed.iter().filter(|r| r.rtype.0 != 46) {
        if !signed_set.contains(&(canonical_key(&record.name), record.rtype.0)) {
            unsigned.push(format!("{} {}", record.name, record.rtype.0));
        }
    }
    assert!(unsigned.is_empty(), "서명이 빠진 RRset: {unsigned:?}");

    // The signatures must also validate.
    let target = n("h00000.example.com");
    let rrset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&target) && r.rtype == RecordType::A)
        .cloned()
        .collect();
    let sigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&target) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == RecordType::A.0)
        .collect();
    crate::validate_rrset(&rrset, &sigs, &[signer.dnskey()], now as u32)
        .expect("병렬로 만든 서명도 검증되어야 합니다");
}

#[test]
fn signed_zone_validates_with_own_verifier() {
    let signer = ZoneSigner::generate(n("example.com"), [7u8; 32]);
    let now = 1_700_000_000u64;
    let signed = sign_zone(&zone_records(), &signer, now);

    let dnskey = signer.dnskey();

    let rrset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype == RecordType::A)
        .cloned()
        .collect();
    let sigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == RecordType::A.0)
        .collect();
    assert!(!sigs.is_empty(), "www A RRSIG 존재");
    crate::validate_rrset(&rrset, &sigs, &[dnskey.clone()], now as u32).expect("양성 검증");

    let keyset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("example.com")) && r.rtype.0 == 48)
        .cloned()
        .collect();
    let keysigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == 48)
        .collect();
    crate::validate_rrset(&keyset, &keysigs, &[dnskey.clone()], now as u32).expect("DNSKEY 검증");
    let ds = signer.ds().expect("DS");
    crate::verify_ds(&ds, &dnskey, &n("example.com")).expect("DS 일치");

    let nsecs: Vec<Record> = signed.iter().filter(|r| r.rtype.0 == 47).cloned().collect();
    assert!(!nsecs.is_empty(), "NSEC 체인 존재");
    assert!(
        crate::prove_name_nonexistent(&nsecs, &n("nope.example.com")),
        "NXDOMAIN 부재증명"
    );

    assert!(!crate::prove_name_nonexistent(
        &nsecs,
        &n("www.example.com")
    ));

    assert!(
        crate::prove_nodata(&nsecs, &n("www.example.com"), 28),
        "NODATA 증명"
    );
    assert!(
        !crate::prove_nodata(&nsecs, &n("www.example.com"), 1),
        "A는 있음"
    );
}

#[test]
fn nsec3_signed_zone_validates() {
    let signer = ZoneSigner::generate(n("example.com"), [21u8; 32]);
    let now = 1_700_000_000u64;
    let salt = vec![0xab, 0xcd];
    let mode = DenialMode::Nsec3(Nsec3Params {
        iterations: 0,
        salt: salt.clone(),
    });
    let mut source = zone_records();
    source.push(Record::new(
        n("deep.example.com"),
        300,
        RData::A(Ipv4Addr::new(10, 0, 0, 3)),
    ));
    let signed = sign_zone_with(&source, &signer, now, &mode);

    let nsec3s: Vec<Record> = signed.iter().filter(|r| r.rtype.0 == 50).cloned().collect();
    assert!(nsec3s.len() >= 3, "owner마다 NSEC3");
    assert!(signed.iter().any(|r| r.rtype.0 == 51), "NSEC3PARAM 부착");

    let denial = pick_denial_nsec3(&nsec3s, &n("nope.example.com"), true);
    assert!(!denial.is_empty(), "부재증명 NSEC3 선택");
    assert!(
        crate::prove_name_nonexistent_nsec3(&denial, &n("nope.example.com")),
        "NSEC3 NXDOMAIN 증명"
    );

    let nd = pick_denial_nsec3(&nsec3s, &n("www.example.com"), false);
    assert!(
        crate::prove_nodata_nsec3(&nd, &n("www.example.com"), 28),
        "NSEC3 NODATA"
    );
    assert!(
        !crate::prove_nodata_nsec3(&nd, &n("www.example.com"), 1),
        "A는 있음"
    );

    let deep_query = n("missing.deep.example.com");
    let deep_denial = pick_denial_nsec3(&nsec3s, &deep_query, true);
    let deep_hash = crate::nsec3_hash(&n("deep.example.com"), &salt, 0);
    assert!(deep_denial.iter().any(|record| {
        record
            .name
            .labels()
            .first()
            .and_then(onetdns_core::from_base32hex)
            .is_some_and(|hash| hash == deep_hash)
    }));

    let owner = &nsec3s[0].name;
    let set: Vec<Record> = nsec3s
        .iter()
        .filter(|r| r.name.eq_ignore_case(owner))
        .cloned()
        .collect();
    let sigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(owner) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == 50)
        .collect();
    assert!(!sigs.is_empty(), "RRSIG(NSEC3)");
    crate::validate_rrset(&set, &sigs, &[signer.dnskey()], now as u32).expect("NSEC3 RRSIG 검증");
}

/// An empty non-terminal has no records but exists in the tree; leaving it out would prove it
/// absent.
#[test]
fn denial_chains_include_empty_nonterminals() {
    let signer = ZoneSigner::generate(n("example.com"), [31u8; 32]);
    let now = 1_700_000_000u64;
    let mut source = zone_records();
    source.push(Record::new(
        n("leaf.empty.example.com"),
        300,
        RData::A(Ipv4Addr::new(10, 0, 0, 4)),
    ));
    let empty = n("empty.example.com");

    let nsec_signed = sign_zone_with(&source, &signer, now, &DenialMode::Nsec);
    let nsecs: Vec<Record> = nsec_signed
        .into_iter()
        .filter(|record| record.rtype == RecordType::NSEC)
        .collect();
    assert!(nsecs
        .iter()
        .any(|record| record.name.eq_ignore_case(&empty)));
    assert!(crate::prove_nodata(&nsecs, &empty, RecordType::AAAA.0));

    let params = Nsec3Params {
        iterations: 0,
        salt: vec![0xab, 0xcd],
    };
    let nsec3_signed = sign_zone_with(&source, &signer, now, &DenialMode::Nsec3(params.clone()));
    let nsec3s: Vec<Record> = nsec3_signed
        .into_iter()
        .filter(|record| record.rtype == RecordType::NSEC3)
        .collect();
    let empty_hash = crate::nsec3_hash(&empty, &params.salt, params.iterations);
    assert!(nsec3s
        .iter()
        .any(|record| crate::nsec3::nsec3_owner_hash(record)
            .is_some_and(|owner| owner[..] == empty_hash)));
    assert!(crate::prove_nodata_nsec3(
        &nsec3s,
        &empty,
        RecordType::AAAA.0
    ));
}

#[test]
fn delegation_ns_and_glue_are_not_zone_signed() {
    let signer = ZoneSigner::generate(n("example.com"), [32u8; 32]);
    let now = 1_700_000_000u64;
    let child = n("child.example.com");
    let glue = n("ns.child.example.com");
    let nested = n("deep.child.example.com");
    let mut source = zone_records();
    source.push(Record::new(child.clone(), 300, RData::Ns(glue.clone())));
    source.push(Record::new(
        child.clone(),
        300,
        RData::Unknown(43, vec![0, 1, 13, 2]),
    ));
    source.push(Record::new(
        glue.clone(),
        300,
        RData::A(Ipv4Addr::new(10, 0, 0, 53)),
    ));
    source.push(Record::new(
        n("host.child.example.com"),
        300,
        RData::A(Ipv4Addr::new(10, 0, 0, 54)),
    ));
    source.push(Record::new(
        nested.clone(),
        300,
        RData::Ns(n("ns.deep.child.example.com")),
    ));
    source.push(Record::new(
        nested.clone(),
        300,
        RData::Unknown(43, vec![0, 2, 13, 2]),
    ));

    let signed = sign_zone_with(&source, &signer, now, &DenialMode::Nsec);
    let signatures = |owner: &Name, covered: RecordType| {
        signed
            .iter()
            .filter(|record| record.name.eq_ignore_case(owner))
            .filter_map(Rrsig::from_record)
            .filter(|signature| signature.type_covered == covered.0)
            .count()
    };
    assert_eq!(signatures(&child, RecordType::NS), 0);
    assert_eq!(signatures(&child, RecordType::DS), 1);
    assert_eq!(signatures(&glue, RecordType::A), 0);
    assert_eq!(signatures(&nested, RecordType::DS), 0);
    let child_nsec = signed
        .iter()
        .find(|record| record.rtype == RecordType::NSEC && record.name.eq_ignore_case(&child))
        .and_then(crate::Nsec::from_record)
        .expect("delegation NSEC");
    assert!(child_nsec.has_type(RecordType::NS.0));
    assert!(child_nsec.has_type(RecordType::DS.0));
    assert!(!child_nsec.has_type(RecordType::A.0));
    assert!(!signed
        .iter()
        .any(|record| record.rtype == RecordType::NSEC && record.name.eq_ignore_case(&glue)));
    assert!(!signed
        .iter()
        .any(|record| record.rtype == RecordType::NSEC && record.name.eq_ignore_case(&nested)));

    let params = Nsec3Params {
        iterations: 0,
        salt: vec![0xab, 0xcd],
    };
    let nsec3_signed = sign_zone_with(&source, &signer, now, &DenialMode::Nsec3(params.clone()));
    let child_hash = crate::nsec3_hash(&child, &params.salt, params.iterations);
    let glue_hash = crate::nsec3_hash(&glue, &params.salt, params.iterations);
    let nested_hash = crate::nsec3_hash(&nested, &params.salt, params.iterations);
    let hashes: Vec<Vec<u8>> = nsec3_signed
        .iter()
        .filter(|record| record.rtype == RecordType::NSEC3)
        .filter_map(crate::nsec3::nsec3_owner_hash)
        .map(Vec::from)
        .collect();
    assert!(hashes.contains(&child_hash));
    assert!(!hashes.contains(&glue_hash));
    assert!(!hashes.contains(&nested_hash));
}

#[test]
#[expect(clippy::too_many_lines)]
fn dnssec_negative_proof_corpus() {
    let signer = ZoneSigner::generate(n("example.com"), [42u8; 32]);
    let now = 1_700_000_000u64;
    let nowu = now as u32;
    let signed = sign_zone_with(&zone_records(), &signer, now, &DenialMode::Nsec);
    let dnskey = signer.dnskey();

    let rrset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype == RecordType::A)
        .cloned()
        .collect();
    let sigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == RecordType::A.0)
        .collect();
    assert!(!rrset.is_empty() && !sigs.is_empty());

    crate::validate_rrset(&rrset, &sigs, &[dnskey.clone()], nowu).expect("기준 양성");

    let expired_at = (now + VALIDITY + 100) as u32;
    assert!(
        crate::validate_rrset(&rrset, &sigs, &[dnskey.clone()], expired_at).is_err(),
        "만료 서명 거부"
    );

    let before = (now - INCEPTION_SKEW - 100) as u32;
    assert!(
        crate::validate_rrset(&rrset, &sigs, &[dnskey.clone()], before).is_err(),
        "미도래 서명 거부"
    );

    let mut tampered = rrset.clone();
    if let RData::A(ip) = &mut tampered[0].rdata {
        *ip = Ipv4Addr::new(6, 6, 6, 6);
    }
    assert!(
        crate::validate_rrset(&tampered, &sigs, &[dnskey.clone()], nowu).is_err(),
        "변조 rrset 거부"
    );

    let mut badsig = sigs.clone();
    badsig[0].signature[0] ^= 0xff;
    assert!(
        crate::validate_rrset(&rrset, &badsig, &[dnskey.clone()], nowu).is_err(),
        "변조 서명 거부"
    );

    let other = ZoneSigner::generate(n("example.com"), [7u8; 32]);
    assert!(
        crate::validate_rrset(&rrset, &sigs, &[other.dnskey()], nowu).is_err(),
        "타 키 거부"
    );

    let mut ds = signer.ds().expect("DS");
    ds.digest[0] ^= 0xff;
    assert!(
        crate::verify_ds(&ds, &dnskey, &n("example.com")).is_err(),
        "변조 DS 거부"
    );

    let keyset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("example.com")) && r.rtype.0 == 48)
        .cloned()
        .collect();
    let keysigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == 48)
        .collect();
    assert!(
        crate::validate_dnskey_set(
            &keyset,
            &keysigs,
            &[other.ds().unwrap()],
            &n("example.com"),
            nowu
        )
        .is_err(),
        "비매칭 DS → 매칭 KSK 없음으로 거부"
    );
    crate::validate_dnskey_set(
        &keyset,
        &keysigs,
        &[signer.ds().unwrap()],
        &n("example.com"),
        nowu,
    )
    .expect("정상 DNSKEY 검증");

    let nsecs: Vec<Record> = signed.iter().filter(|r| r.rtype.0 == 47).cloned().collect();
    assert!(
        crate::prove_name_nonexistent(&nsecs, &n("nope.example.com")),
        "NXDOMAIN 부재증명"
    );
    let owner = nsecs[0].name.clone();
    let nset: Vec<Record> = nsecs
        .iter()
        .filter(|r| r.name.eq_ignore_case(&owner))
        .cloned()
        .collect();
    let nsigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&owner) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == 47)
        .collect();
    crate::validate_rrset(&nset, &nsigs, &[dnskey.clone()], nowu).expect("NSEC RRSIG 검증");
    assert!(
        crate::validate_rrset(&nset, &nsigs, &[dnskey.clone()], expired_at).is_err(),
        "만료 NSEC 거부(denial도 시간유효 필요)"
    );
}

#[test]
fn signer_key_persists_via_pem() {
    let s1 = ZoneSigner::generate(n("example.com"), [7u8; 32]);
    let pem = s1.to_pkcs8_pem().expect("pem");
    let s2 = ZoneSigner::from_pkcs8_pem(&pem, n("example.com")).expect("load");
    assert_eq!(
        s1.dnskey().key_tag(),
        s2.dnskey().key_tag(),
        "키 영속화 → 같은 key_tag/DS"
    );
    assert_eq!(s1.ds().unwrap().digest, s2.ds().unwrap().digest);
}

#[test]
fn ksk_zsk_split_signs_and_validates() {
    let signer = ZoneSigner::generate_split(n("example.com"), [31u8; 32], [32u8; 32]);
    assert!(signer.is_split());
    let now = 1_700_000_000u64;
    let signed = sign_zone(&zone_records(), &signer, now);
    let keys = signer.dnskeys();
    assert_eq!(keys.len(), 2, "ZSK+KSK 게시");
    assert_eq!(signer.dnskey().flags, 256, "ZSK flags 256");
    assert_eq!(signer.ksk_dnskey().unwrap().flags, 257, "KSK flags 257 SEP");

    let ds = signer.ds().unwrap();
    assert_eq!(
        ds.key_tag,
        signer.ksk_dnskey().unwrap().key_tag(),
        "DS는 KSK"
    );

    let keyset: Vec<Record> = signed.iter().filter(|r| r.rtype.0 == 48).cloned().collect();
    assert_eq!(keyset.len(), 2);
    let keysigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == 48)
        .collect();
    crate::validate_rrset(&keyset, &keysigs, &keys, now as u32).expect("DNSKEY(KSK) 검증");

    let rrset: Vec<Record> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype.0 == 1)
        .cloned()
        .collect();
    let asigs: Vec<Rrsig> = signed
        .iter()
        .filter(|r| r.name.eq_ignore_case(&n("www.example.com")) && r.rtype.0 == 46)
        .filter_map(Rrsig::from_record)
        .filter(|s| s.type_covered == 1)
        .collect();
    assert_eq!(asigs[0].key_tag, signer.dnskey().key_tag(), "A는 ZSK 서명");
    crate::validate_rrset(&rrset, &asigs, &keys, now as u32).expect("A(ZSK) 검증");
}

/// Seeds of two keys sharing a key tag: 65,537 keys cannot all have different 16-bit tags.
fn seeds_sharing_a_tag() -> ([u8; 32], [u8; 32]) {
    let mut first_with_tag = std::collections::HashMap::new();
    (0u32..=65_536)
        .find_map(|index| {
            let mut seed = [0u8; 32];
            seed[..4].copy_from_slice(&index.to_le_bytes());
            let tag = ZoneSigner::generate(n("example.com"), seed)
                .dnskey()
                .key_tag();
            first_with_tag
                .insert(tag, seed)
                .map(|earlier| (earlier, seed))
        })
        .unwrap()
}

#[test]
/// A new key can share the old key's tag, and an RRSIG names its key only by tag. The old key's
/// signatures kept under the new key fail once the old key leaves the DNSKEY set.
fn resigning_with_a_new_key_of_the_old_tag_signs_everything_again() {
    let (old_seed, new_seed) = seeds_sharing_a_tag();
    let old = ZoneSigner::generate(n("example.com"), old_seed);
    let new = ZoneSigner::generate(n("example.com"), new_seed);
    let now = 1_700_000_000u64;
    let records = zone_records();
    let all = sign_zone_reusing(&records, &new, now, &DenialMode::Nsec, &[]).new_signatures;
    let previous = sign_zone(&records, &old, now);
    assert_eq!(
        sign_zone_reusing(&records, &new, now + 60, &DenialMode::Nsec, &previous).new_signatures,
        all,
        "옛 키의 서명을 새 키의 서명으로 다시 썼습니다"
    );

    // The set also holding the new key does not make the old key's signatures its own.
    let mut both: Vec<Record> = previous
        .iter()
        .filter(|record| record.rtype.0 != 48)
        .cloned()
        .collect();
    both.extend(new.dnskey_records(300));
    both.extend(old.dnskey_records(300));
    assert_eq!(
        sign_zone_reusing(&records, &new, now + 60, &DenialMode::Nsec, &both).new_signatures,
        all,
        "같은 태그의 키가 둘인 DNSKEY 의 서명을 새 키의 서명으로 다시 썼습니다"
    );
}

#[test]
/// A KSK rollover publishes both KSKs, so the DNSKEY RRset stays the same. The old KSK's signature
/// kept under a new KSK of its tag leaves no signature by the key the DS names.
fn a_new_ksk_of_the_old_tag_signs_the_dnskey_rrset_again() {
    let (old_seed, new_seed) = seeds_sharing_a_tag();
    let ksk = |seed| ZoneSigner::generate(n("example.com"), seed).dnskey();
    let old = ZoneSigner::generate_split(n("example.com"), [31u8; 32], old_seed)
        .with_published_keys(vec![ksk(new_seed)]);
    let new = ZoneSigner::generate_split(n("example.com"), [31u8; 32], new_seed)
        .with_published_keys(vec![ksk(old_seed)]);
    let now = 1_700_000_000u64;
    let previous = sign_zone(&zone_records(), &old, now);
    let resigned = sign_zone_reusing(
        &zone_records(),
        &new,
        now + 60,
        &DenialMode::Nsec,
        &previous,
    );
    assert_eq!(
        resigned.new_signatures, 3,
        "DNSKEY 와, 새 KSK 를 가리키는 CDS·CDNSKEY 만 새로 서명해야 합니다"
    );
    let keyset: Vec<Record> = resigned
        .records
        .iter()
        .filter(|record| record.rtype.0 == 48)
        .cloned()
        .collect();
    let signatures: Vec<Rrsig> = resigned
        .records
        .iter()
        .filter_map(Rrsig::from_record)
        .filter(|signature| signature.type_covered == 48)
        .collect();
    crate::validate_rrset(&keyset, &signatures, &[ksk(new_seed)], (now + 60) as u32)
        .expect("DS 가 가리키는 새 KSK 로 DNSKEY RRset 을 검증하지 못했습니다");
}
