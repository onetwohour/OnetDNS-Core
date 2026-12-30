use std::time::Duration;

use crate::zones::secondary::testing::{axfr_fetch, axfr_test_server};

#[test]
/// Accepting it would use a transfer cut midway as a whole zone.
fn axfr_rejects_transfer_without_closing_soa() {
    let (address, server) = axfr_test_server(false, false);
    let origin = onetdns_proto::Name::from_str("example.test").unwrap();
    let error = axfr_fetch(address, &origin, Duration::from_secs(1)).unwrap_err();
    assert!(
        error.contains("closing") && error.contains("SOA"),
        "{error}"
    );
    server.join().unwrap();
}

#[test]
/// The closing SOA repeats the opening one, so a zone at the record limit still ends.
fn a_zone_at_the_record_limit_ends_with_its_closing_soa() {
    use onetdns_authority::budget::ZONE_RECORDS;
    let zone = onetdns_authority::parse_zone(
        "$ORIGIN limit.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\n",
        "limit.test",
    )
    .unwrap();
    let records = zone.axfr_records();
    let message = |answers: &[onetdns_proto::Record]| onetdns_proto::Message {
        answers: answers.to_vec(),
        ..Default::default()
    };
    for (last, ends) in [(&records[2..], true), (&records[1..2], false)] {
        let mut sequence = super::AxfrSequence::new(zone.origin());
        assert_eq!(sequence.accept(&message(&records[..2])), Ok(false));
        sequence.record_count = ZONE_RECORDS;
        assert_eq!(
            sequence.accept(&message(last)).ok(),
            ends.then_some(true),
            "한도만큼 받은 뒤에는 닫는 SOA 만 받습니다"
        );
    }
}

#[test]
fn axfr_accepts_matching_opening_and_closing_soa() {
    let (address, server) = axfr_test_server(true, false);
    let origin = onetdns_proto::Name::from_str("example.test").unwrap();
    let records = axfr_fetch(address, &origin, Duration::from_secs(1)).unwrap();
    assert_eq!(records.len(), 3);
    assert_eq!(records.first(), records.last());
    server.join().unwrap();
}
