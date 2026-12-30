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
fn an_axfr_ends_at_a_closing_soa_equal_to_the_opening_one_with_nothing_after_it() {
    let records = |serial| {
        onetdns_authority::parse_zone(
            &format!("$ORIGIN end.test.\n@ IN SOA ns admin {serial} 300 60 86400 60\n@ IN NS ns\n"),
            "end.test",
        )
        .unwrap()
        .axfr_records()
    };
    let [soa, ns, closing] = records(1).try_into().unwrap();
    let message = |answers: Vec<onetdns_proto::Record>| onetdns_proto::Message {
        answers,
        ..Default::default()
    };
    let other = onetdns_proto::Name::from_str("other.test").unwrap();
    assert!(
        super::AxfrSequence::new(&other)
            .accept(&message(vec![soa.clone()]))
            .is_err(),
        "다른 영역의 SOA 로 시작하는 전송을 받았습니다"
    );
    let ends = |rest: &[&onetdns_proto::Record]| {
        let mut sequence = super::AxfrSequence::new(&soa.name);
        let opened = sequence.accept(&message(vec![soa.clone(), ns.clone()]));
        assert_eq!(opened, Ok(false));
        sequence.accept(&message(
            rest.iter().map(|&record| record.clone()).collect(),
        ))
    };
    assert_eq!(ends(&[&ns]), Ok(false));
    assert_eq!(ends(&[&ns, &closing]), Ok(true));
    assert!(
        ends(&[&closing, &ns]).is_err(),
        "닫는 SOA 뒤에 레코드가 더 있는 전송을 받았습니다"
    );
    assert!(
        ends(&[&records(2)[0]]).is_err(),
        "처음과 다른 SOA 로 닫은 전송을 받았습니다"
    );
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
