use super::*;
use crate::{RData, RecordType};

fn txt(owner: &str, ttl: u32, text: &str) -> Record {
    let name = Name::from_str(owner).unwrap();
    Record::new(name, ttl, RData::Txt(vec![text.as_bytes().to_vec()]))
}

fn alias(owner: &str, ttl: u32, target: &str) -> Record {
    let name = Name::from_str(owner).unwrap();
    Record::new(name, ttl, RData::Ns(Name::from_str(target).unwrap()))
}

#[test]
fn a_canonical_zone_has_each_record_once_under_one_ttl_per_rrset() {
    let mut records = vec![
        txt("b.example", 60, "one"),
        alias("sub.B.example", 60, "ns.example"),
        txt("example", 300, "apex"),
        alias("B.example", 60, "NS.example"),
        txt("B.example", 30, "two"),
        alias("b.example", 60, "ns.EXAMPLE"),
        txt("b.example", 60, "one"),
    ];
    assert_eq!(canonicalize(&mut records), 2);
    let expected = [
        txt("example", 300, "apex"),
        alias("B.example", 60, "NS.example"),
        txt("b.example", 30, "one"),
        txt("B.example", 30, "two"),
        alias("sub.B.example", 60, "ns.example"),
    ];
    assert_eq!(records, expected);
    assert_eq!(canonicalize(&mut records), 0);
    assert_eq!(records, expected);
}

#[test]
fn signatures_over_one_type_are_an_rrset_of_their_own() {
    let signature = |ttl, covered: RecordType, key: u8| Record {
        rtype: RecordType::RRSIG,
        ..Record::new(
            Name::from_str("a.example").unwrap(),
            ttl,
            RData::Unknown(
                RecordType::RRSIG.0,
                [&covered.0.to_be_bytes()[..], &[key]].concat(),
            ),
        )
    };
    let mut records = vec![
        signature(50, RecordType::TXT, 1),
        signature(40, RecordType::A, 1),
        signature(30, RecordType::TXT, 2),
        signature(u32::MAX, RecordType::AAAA, 1),
        signature(60, RecordType::A, 2),
        signature(60, RecordType::TXT, 1),
    ];
    assert_eq!(canonicalize(&mut records), 1);
    let expected = [
        signature(40, RecordType::A, 1),
        signature(40, RecordType::A, 2),
        signature(30, RecordType::TXT, 1),
        signature(30, RecordType::TXT, 2),
        signature(0, RecordType::AAAA, 1),
    ];
    assert_eq!(records, expected);
}

#[test]
fn an_rrset_is_written_in_the_order_of_its_canonical_data() {
    let set = [alias("A", 60, "Y.b"), alias("a", 30, "x.B")];
    let mut written = Vec::new();
    push_rrset(&mut written, &set[0].name, |record| record.ttl, set.iter());
    let expected: [&[u8]; 2] = [
        b"\x01a\0\0\x02\0\x01\0\0\0\x1e\0\x05\x01x\x01b\0",
        b"\x01a\0\0\x02\0\x01\0\0\0\x3c\0\x05\x01y\x01b\0",
    ];
    assert_eq!(written, expected.concat());
}

#[test]
fn rrsets_are_compared_without_order_or_letter_case() {
    let set = [alias("a", 60, "x.b"), alias("a", 60, "y.b")];
    let same = [alias("A", 60, "Y.b"), alias("a", 60, "x.B")];
    assert!(same_data(&set, &same));
    assert!(same_data(&[], &[]));
    for other in [
        vec![alias("a", 60, "x.b")],
        vec![alias("a", 60, "x.b"), alias("a", 60, "x.b")],
        vec![alias("a", 60, "x.b"), alias("a", 30, "y.b")],
        vec![alias("a", 60, "x.b"), alias("a", 60, "z.b")],
    ] {
        assert!(!same_data(&set, &other), "{other:?}");
        assert!(!same_data(&other, &set), "{other:?}");
    }
}
