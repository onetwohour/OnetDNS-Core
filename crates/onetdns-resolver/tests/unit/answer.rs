use super::*;

use onetdns_core::test_alloc;
use onetdns_proto::{DnsClass, Edns};

#[test]
fn a_forwarded_answer_carries_the_id_of_its_request_and_claims_nothing() {
    let request = Message::query(7, Name::from_str("www.example").unwrap(), RecordType::A);
    let mut answer = request.clone();
    answer.header.id = 8;
    answer.header.response = true;
    answer.header.authentic_data = true;
    answer.header.authoritative = true;
    let header = forwarded_answer(&request, answer).header;
    assert_eq!(header.id, 7);
    assert!(!header.authentic_data && !header.authoritative);
}

#[test]
fn an_answer_whose_rrsets_are_whole_gets_its_ttls_without_an_allocation() {
    let set = |rtype: RecordType, data: &[u8]| {
        let rdata = RData::Unknown(rtype.0, data.to_vec());
        Record {
            name: Name::from_str("apex.test").unwrap(),
            rtype,
            class: DnsClass::IN,
            ttl: 60,
            rdata,
        }
    };
    let mut answer = Message {
        authorities: vec![
            set(RecordType::NS, &[0]),
            set(RecordType::SOA, &[0]),
            set(RecordType::RRSIG, &[0, 2]),
            set(RecordType::RRSIG, &[0, 6]),
        ],
        ..Message::default()
    };
    let before = test_alloc::allocations();
    normalize_response_ttls(&mut answer);
    assert_eq!(test_alloc::allocations() - before, 0);
}

#[test]
fn dnssec_records_go_only_to_clients_that_asked_for_them() {
    let name = Name::from_str("signed.example").unwrap();
    let signed_response = || {
        let mut response = Message::query(1, name.clone(), RecordType::A);
        response.header.response = true;
        for (rtype, section) in [
            (RecordType::A, 0usize),
            (RecordType::RRSIG, 0),
            (RecordType::DNSKEY, 0),
            (RecordType::NSEC, 1),
            (RecordType::RRSIG, 1),
            (RecordType::DS, 1),
        ] {
            let record = Record::new(name.clone(), 60, RData::Unknown(rtype.0, vec![1, 2, 3, 4]));
            let mut record = record;
            record.rtype = rtype;
            if section == 0 {
                response.answers.push(record);
            } else {
                response.authorities.push(record);
            }
        }
        response
    };
    let count = |message: &Message, rtype: RecordType| {
        message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .filter(|record| record.rtype == rtype)
            .count()
    };

    let mut plain_request = Message::query(1, name.clone(), RecordType::A);
    plain_request.edns = Some(Edns::default());
    assert!(!plain_request.dnssec_ok());
    let mut plain = signed_response();
    strip_dnssec_unless_requested(&plain_request, &mut plain);
    assert_eq!(
        count(&plain, RecordType::RRSIG),
        0,
        "서명을 걷어내지 않았습니다"
    );
    assert_eq!(
        count(&plain, RecordType::NSEC),
        0,
        "부재 증명을 걷어내지 않았습니다"
    );
    assert_eq!(count(&plain, RecordType::A), 1, "답까지 걷어냈습니다");
    assert_eq!(
        count(&plain, RecordType::DNSKEY),
        1,
        "직접 물을 수 있는 종류를 걷어냈습니다"
    );
    assert_eq!(
        count(&plain, RecordType::DS),
        1,
        "직접 물을 수 있는 종류를 걷어냈습니다"
    );

    let mut signatures_request = plain_request.clone();
    signatures_request.question.as_mut().unwrap().qtype = RecordType::RRSIG;
    let mut signatures = signed_response();
    strip_dnssec_unless_requested(&signatures_request, &mut signatures);
    assert_eq!(
        (
            count(&signatures, RecordType::RRSIG),
            count(&signatures, RecordType::NSEC)
        ),
        (1, 0),
        "직접 물은 서명만 남겨야 합니다"
    );

    let mut do_request = Message::query(1, name.clone(), RecordType::A);
    do_request.edns = Some(Edns {
        dnssec_ok: true,
        ..Edns::default()
    });
    assert!(do_request.dnssec_ok());
    let mut asked = signed_response();
    strip_dnssec_unless_requested(&do_request, &mut asked);
    assert_eq!(
        count(&asked, RecordType::RRSIG),
        2,
        "물어본 쪽의 서명을 걷어냈습니다"
    );
    assert_eq!(
        count(&asked, RecordType::NSEC),
        1,
        "물어본 쪽의 증명을 걷어냈습니다"
    );
}
