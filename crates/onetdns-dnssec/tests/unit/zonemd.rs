use super::*;
use crate::Rrsig;
use onetdns_proto::{RecordType, Soa};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn zonemd_apex_match_preserves_raw_name_octets() {
    let apex = Name::from_str("�").unwrap();
    let raw_owner = Name::from_labels(vec![vec![0xff]]).unwrap();
    let mut rdata = 1u32.to_be_bytes().to_vec();
    rdata.extend_from_slice(&[1, 1]);
    rdata.extend_from_slice(&[0; 48]);
    let record = Record::new(raw_owner, 60, RData::Unknown(ZONEMD_TYPE, rdata));

    assert_eq!(verify_zonemd(&[record], &apex, 1), ZonemdResult::Absent);
}

fn rfc_zone() -> (Vec<Record>, Name) {
    let apex = Name::from_str("example").unwrap();
    let zone = vec![
        Record::new(
            apex.clone(),
            86400,
            RData::Ns(Name::from_str("ns1.example").unwrap()),
        ),
        Record::new(
            apex.clone(),
            86400,
            RData::Ns(Name::from_str("ns2.example").unwrap()),
        ),
        Record::new(
            apex.clone(),
            86400,
            RData::soa(Soa {
                mname: Name::from_str("ns1.example").unwrap(),
                rname: Name::from_str("admin.example").unwrap(),
                serial: 2018031900,
                refresh: 1800,
                retry: 900,
                expire: 604800,
                minimum: 86400,
            }),
        ),
        Record::new(
            Name::from_str("ns1.example").unwrap(),
            3600,
            RData::A("203.0.113.63".parse().unwrap()),
        ),
        Record::new(
            Name::from_str("ns2.example").unwrap(),
            3600,
            RData::Aaaa("2001:db8::63".parse().unwrap()),
        ),
    ];
    (zone, apex)
}

#[test]
fn rfc8976_a1_simple_vector() {
    let (zone, apex) = rfc_zone();
    let digest = compute_zonemd_simple(&zone, &apex, 1).unwrap();
    assert_eq!(
        hex(&digest),
        "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c"
    );
}

#[test]
fn a_digest_is_of_the_set_of_records_without_the_digest_and_its_signature() {
    let (zone, apex) = rfc_zone();
    let digest = |records: &[Record]| {
        let mut records = records.to_vec();
        canonicalize(&mut records);
        compute_zonemd_simple(&records, &apex, SHA384).unwrap()
    };
    let expected = digest(&zone);
    let twice_in_reverse: Vec<Record> = zone.iter().chain(&zone).rev().cloned().collect();
    assert_eq!(digest(&twice_in_reverse), expected);

    let with = |record: Record| digest(&[&zone[..], &[record]].concat());
    let signature = |owner: &str, type_covered| {
        let signature = Rrsig {
            type_covered,
            algorithm: 13,
            labels: 1,
            original_ttl: 86400,
            expiration: 1,
            inception: 0,
            key_tag: 1,
            signer: apex.clone(),
            signature: vec![1; 64],
        };
        crate::testing::rrsig_rec(owner, &signature)
    };
    assert_eq!(with(stale_digest(&apex, SIMPLE, SHA384, 48)), expected);
    assert_eq!(with(signature("example", ZONEMD_TYPE)), expected);
    assert_ne!(with(signature("example", RecordType::NS.0)), expected);
    assert_ne!(with(signature("ns1.example", ZONEMD_TYPE)), expected);
}

fn stale_digest(apex: &Name, scheme: u8, hash_alg: u8, len: usize) -> Record {
    let mut raw = 1u32.to_be_bytes().to_vec();
    raw.extend_from_slice(&[scheme, hash_alg]);
    raw.resize(6 + len, 0);
    Record::new(apex.clone(), 86400, RData::Unknown(ZONEMD_TYPE, raw))
}

#[test]
fn a_refresh_keeps_one_digest_for_each_algorithm_this_server_computes() {
    let (mut zone, apex) = rfc_zone();
    zone.extend([
        stale_digest(&apex, SIMPLE, SHA512, 64),
        stale_digest(&apex, SIMPLE, SHA384, 48),
        stale_digest(&apex, SIMPLE, SHA512, 12),
        stale_digest(&apex, 240, SHA384, 48),
        stale_digest(&apex, SIMPLE, 241, 48),
    ]);
    let below = Record {
        name: Name::from_str("sub.example").unwrap(),
        ..stale_digest(&apex, 240, 240, 12)
    };
    zone.push(below.clone());

    refresh_zonemd(&mut zone);
    let held: Vec<(u8, u8)> = zone
        .iter()
        .filter(|record| at_apex(record, &apex))
        .filter_map(Zonemd::from_record)
        .map(|zonemd| (zonemd.scheme, zonemd.hash_alg))
        .collect();
    assert_eq!(held, [(SIMPLE, SHA512), (SIMPLE, SHA384)]);
    assert!(
        zone.contains(&below),
        "apex 밖의 ZONEMD 는 영역의 다이제스트가 아닙니다"
    );
    assert!(has_zonemd(&zone, &apex));
    zone.retain(|record| !at_apex(record, &apex));
    assert!(
        !has_zonemd(&zone, &apex),
        "apex 밖의 ZONEMD 를 영역의 다이제스트로 봤습니다"
    );
}

#[test]
fn a_refreshed_digest_covers_the_ttls_the_zone_is_served_with() {
    let (mut zone, apex) = rfc_zone();
    let host = Name::from_str("two.example").unwrap();
    let address = |ttl, last| {
        Record::new(
            host.clone(),
            ttl,
            RData::A(std::net::Ipv4Addr::new(192, 0, 2, last)),
        )
    };
    zone.extend([
        address(3600, 1),
        address(60, 2),
        stale_digest(&apex, SIMPLE, SHA384, 48),
    ]);
    refresh_zonemd(&mut zone);
    let served = zone.clone();
    onetdns_proto::normalize_ttls(&mut zone);
    assert_eq!(zone, served);
    assert_eq!(
        verify_zonemd(&zone, &apex, 2018031900),
        ZonemdResult::Verified
    );
}

#[test]
fn each_refreshed_digest_verifies_by_itself() {
    let (mut zone, apex) = rfc_zone();
    zone.extend([
        stale_digest(&apex, SIMPLE, SHA512, 64),
        stale_digest(&apex, SIMPLE, SHA384, 48),
    ]);
    refresh_zonemd(&mut zone);
    for dropped in 0..2 {
        let mut one = zone.clone();
        let position = one
            .iter()
            .rposition(|record| at_apex(record, &apex))
            .unwrap()
            - dropped;
        one.remove(position);
        assert_eq!(
            verify_zonemd(&one, &apex, 2018031900),
            ZonemdResult::Verified
        );
    }
}

#[test]
fn verify_roundtrip_and_tamper() {
    let (mut zone, apex) = rfc_zone();
    let digest = compute_zonemd_simple(&zone, &apex, 1).unwrap();
    let mut rd = 2018031900u32.to_be_bytes().to_vec();
    rd.push(1);
    rd.push(1);
    rd.extend_from_slice(&digest);
    zone.push(Record::new(
        apex.clone(),
        86400,
        RData::Unknown(ZONEMD_TYPE, rd),
    ));
    canonicalize(&mut zone);

    assert_eq!(
        verify_zonemd(&zone, &apex, 2018031900),
        ZonemdResult::Verified
    );

    assert_eq!(verify_zonemd(&zone, &apex, 1), ZonemdResult::Mismatch);

    let mut tampered = zone.clone();
    tampered.push(Record::new(
        Name::from_str("evil.example").unwrap(),
        3600,
        RData::A("203.0.113.66".parse().unwrap()),
    ));
    canonicalize(&mut tampered);
    assert_eq!(
        verify_zonemd(&tampered, &apex, 2018031900),
        ZonemdResult::Mismatch
    );

    let (bare, apex2) = rfc_zone();
    assert_eq!(
        verify_zonemd(&bare, &apex2, 2018031900),
        ZonemdResult::Absent
    );
}
