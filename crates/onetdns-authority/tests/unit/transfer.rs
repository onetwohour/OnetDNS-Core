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
fn transfer_messages_are_full_and_leave_room_for_what_is_added() {
    let mut records = zone().axfr_records();
    let soa = records.pop().unwrap();
    records.extend((0..300u16).map(|index| Record {
        name: n(&format!("r{index}.example.com")),
        rdata: onetdns_proto::RData::Unknown(65280, vec![0; 1000]),
        rtype: RecordType(65280),
        ..soa.clone()
    }));
    records.push(soa);
    let zone = Zone::from_records(records).unwrap();
    let templates = zone.axfr_wire_templates().unwrap();
    let room = MAX_DNS_WIRE_LEN - OPT - TSIG_ROOM;
    assert!(templates.len() > 2);
    assert!(templates.iter().all(|message| message.len() <= room));
    let full = &templates[..templates.len() - 1];
    assert!(full.iter().all(|message| message.len() > room - 4000));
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
