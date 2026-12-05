use super::*;
use onetdns_proto::Soa;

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
