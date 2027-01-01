use super::*;

use onetdns_proto::Edns;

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
    plain_request.additionals.push(
        Edns::default()
            .try_to_record()
            .expect("OPT를 만들 수 있어야 합니다"),
    );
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
    signatures_request.questions[0].qtype = RecordType::RRSIG;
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
    let mut edns = Edns::default();
    edns.dnssec_ok = true;
    do_request
        .additionals
        .push(edns.try_to_record().expect("OPT를 만들 수 있어야 합니다"));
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
