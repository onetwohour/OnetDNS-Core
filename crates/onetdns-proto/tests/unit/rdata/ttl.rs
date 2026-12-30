use super::*;
use crate::name::Name;
use crate::rdata::DnsClass;
use std::net::Ipv4Addr;

fn a(name: &str, ttl: u32, last: u8) -> Record {
    Record::new(
        Name::from_str(name).unwrap(),
        ttl,
        RData::A(Ipv4Addr::new(192, 0, 2, last)),
    )
}

#[test]
fn a_ttl_above_the_ceiling_becomes_zero() {
    let mut records = vec![
        a("x.example.com", 0x8000_0000, 1),
        a("y.example.com", 300, 2),
    ];
    normalize_ttls(&mut records);
    assert_eq!(records[0].ttl, 0);
    assert_eq!(records[1].ttl, 300, "Values below the cap are unchanged");

    let mut edge = vec![a("z.example.com", MAX_TTL, 3)];
    normalize_ttls(&mut edge);
    assert_eq!(edge[0].ttl, MAX_TTL, "The cap itself is a valid value");
}

#[test]
fn one_rrset_leaves_with_one_ttl() {
    let mut records = vec![
        a("host.example.com", 900, 10),
        a("host.example.com", 100, 11),
        a("other.example.com", 700, 12),
    ];
    normalize_ttls(&mut records);
    assert_eq!(records[0].ttl, 100);
    assert_eq!(records[1].ttl, 100);
    assert_eq!(records[2].ttl, 700, "Other names are not grouped");
}

#[test]
/// Case-insensitive, per RFC 4343.
fn case_does_not_split_an_rrset() {
    let mut records = vec![
        a("Host.Example.COM", 900, 10),
        a("host.example.com", 100, 11),
    ];
    normalize_ttls(&mut records);
    assert_eq!((records[0].ttl, records[1].ttl), (100, 100));
}

#[test]
/// A value zeroed by the ceiling pulls its whole RRset to 0.
fn the_ceiling_rule_runs_before_the_rrset_rule() {
    let mut records = vec![
        a("host.example.com", 0x8000_0000, 10),
        a("host.example.com", 300, 11),
    ];
    normalize_ttls(&mut records);
    assert_eq!((records[0].ttl, records[1].ttl), (0, 0));
}

#[test]
/// OPT's TTL field holds extended rcode and DO, not a lifetime.
fn the_opt_pseudo_record_is_left_alone() {
    let flags = 0x8000_0000u32;
    let mut records = vec![Record {
        name: Name::root(),
        rtype: RecordType::OPT,
        class: DnsClass(1232),
        ttl: flags,
        rdata: RData::Unknown(RecordType::OPT.0, Vec::new()),
    }];
    normalize_ttls(&mut records);
    assert_eq!(records[0].ttl, flags);
}

#[test]
fn signatures_over_different_types_are_different_rrsets() {
    let sig = |covered: u16, ttl: u32| {
        let mut raw = covered.to_be_bytes().to_vec();
        raw.extend_from_slice(&[13, 2, 0, 0, 0, 0, 0]);
        Record {
            name: Name::from_str("host.example.com").unwrap(),
            rtype: RecordType::RRSIG,
            class: DnsClass::IN,
            ttl,
            rdata: RData::Unknown(RecordType::RRSIG.0, raw),
        }
    };
    let mut records = vec![sig(1, 900), sig(28, 100), sig(1, 500)];
    normalize_ttls(&mut records);
    assert_eq!(
        records[0].ttl, 500,
        "Only signatures covering A are grouped"
    );
    assert_eq!(
        records[1].ttl, 100,
        "Signatures covering AAAA are unchanged"
    );
    assert_eq!(records[2].ttl, 500);
}
