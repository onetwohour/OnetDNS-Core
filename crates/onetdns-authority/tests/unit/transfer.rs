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
fn records_on_the_wire_are_those_that_were_read() {
    let zone = zone();
    let mut rdata = Vec::new();
    let records = zone.axfr_records();
    let expected = records.iter().map(|record| {
        let mut wire = Vec::new();
        record.on_wire(&mut rdata).append_to(&mut wire);
        wire
    });
    let sent = zone.axfr().map(|record| {
        let mut wire = Vec::new();
        record.append_to(&mut wire);
        assert_eq!(record.wire_bytes(), wire.len());
        wire
    });
    assert_eq!(
        sent.collect::<Vec<_>>(),
        expected.collect::<Vec<_>>(),
        "저장한 바이트가 레코드와 다릅니다"
    );
    let soa = zone.wire_soa().unwrap().wire_bytes();
    let all: usize = zone.axfr().map(|record| record.wire_bytes()).sum();
    assert_eq!(zone.wire_bytes(), all - soa);
    assert_eq!(zone.record_count(), zone.axfr().count() - 1);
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
