use super::*;
use std::net::Ipv4Addr;

use onetdns_proto::{Name, RData, Record};

use crate::testing::query;

#[test]
fn final_response_requires_relevant_class_and_negative_soa() {
    let request = query("host.example");
    let question = request.questions[0].clone();
    let mut response = Message::default();
    response.header.response = true;
    response.questions = request.questions.clone();

    let mut wrong_class = Record::new(
        question.name.clone(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    wrong_class.class = onetdns_proto::DnsClass(3);
    response.answers.push(wrong_class);
    assert_eq!(response_class(&request, &response), RespClass::Incomplete);

    response.answers.clear();
    response.header.rcode = ResponseCode::NXDomain.0;
    assert_eq!(response_class(&request, &response), RespClass::Incomplete);

    response.authorities.push(Record::new(
        Name::from_str("attacker.invalid").unwrap(),
        60,
        RData::soa(onetdns_proto::Soa {
            mname: Name::from_str("ns.attacker.invalid").unwrap(),
            rname: Name::from_str("hostmaster.attacker.invalid").unwrap(),
            serial: 1,
            refresh: 60,
            retry: 60,
            expire: 3600,
            minimum: 60,
        }),
    ));
    assert_eq!(response_class(&request, &response), RespClass::Incomplete);

    response.authorities.clear();
    response.authorities.push(Record::new(
        Name::from_str("example").unwrap(),
        60,
        RData::soa(onetdns_proto::Soa {
            mname: Name::from_str("ns.example").unwrap(),
            rname: Name::from_str("hostmaster.example").unwrap(),
            serial: 1,
            refresh: 60,
            retry: 60,
            expire: 3600,
            minimum: 60,
        }),
    ));
    assert_eq!(response_class(&request, &response), RespClass::Final);

    response.answers.push(Record::new(
        question.name,
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 2)),
    ));
    assert_eq!(response_class(&request, &response), RespClass::Incomplete);
}

#[test]
fn yxdomain_is_final_not_retryable() {
    let request = Message::query(1, Name::from_str("host.example").unwrap(), RecordType::A);
    let mut response = request.clone();
    response.header.response = true;
    response.header.rcode = ResponseCode::YXDomain.0;
    assert_eq!(response_class(&request, &response), RespClass::Final);
}

#[test]
fn final_response_rejects_unrelated_any_and_conflicting_cname_data() {
    let mut any_request =
        Message::query(1, Name::from_str("host.example").unwrap(), RecordType::ANY);
    let mut response = any_request.clone();
    response.header.response = true;
    response.answers.push(Record::new(
        Name::from_str("attacker.invalid").unwrap(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 1)),
    ));
    assert_eq!(
        response_class(&any_request, &response),
        RespClass::Incomplete
    );

    response.answers.clear();
    response.answers.push(Record::new(
        any_request.questions[0].name.clone(),
        300,
        RData::A(Ipv4Addr::new(192, 0, 2, 2)),
    ));
    assert_eq!(response_class(&any_request, &response), RespClass::Final);

    any_request.questions[0].qtype = RecordType::A;
    response.questions = any_request.questions.clone();
    response.answers.push(Record::new(
        any_request.questions[0].name.clone(),
        300,
        RData::Cname(Name::from_str("target.example").unwrap()),
    ));
    assert_eq!(
        response_class(&any_request, &response),
        RespClass::Incomplete
    );
}
