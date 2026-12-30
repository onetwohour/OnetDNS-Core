use super::*;
use crate::testing::{n, zone};

#[test]
fn records_are_given_in_canonical_order_each_once() {
    let records = zone().axfr_records();
    let [soa, inner @ .., last] = records.as_slice() else {
        panic!("{records:?}");
    };
    assert_eq!((soa, soa.rtype), (last, RecordType::SOA));
    assert_eq!(inner.len(), 16);
    assert!(inner.iter().all(|record| record.rtype != RecordType::SOA));
    let in_order = |pair: &[Record]| pair[0].name.canonical_cmp(&pair[1].name).is_le();
    assert!(inner.windows(2).all(in_order), "{inner:?}");
}

#[test]
fn from_records_roundtrips_axfr() {
    let axfr = zone().axfr_records();
    let z2 = Zone::from_records(axfr).unwrap();
    assert!(z2.origin().eq_ignore_case(&n("example.com")));
    assert_eq!(
        z2.query(&n("www.example.com"), RecordType::A).answers.len(),
        1
    );

    assert_eq!(
        z2.query(&n("example.com"), RecordType::SOA).answers.len(),
        1
    );
}
