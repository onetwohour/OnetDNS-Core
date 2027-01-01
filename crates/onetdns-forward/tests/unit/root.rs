use onetdns_proto::{DnsClass, Name, RData, Record, RecordType};

use super::*;

#[test]
fn the_age_an_http_cache_gave_comes_off_every_ttl() {
    let name = Name::from_str("www.example").unwrap();
    let record = |ttl| Record::new(name.clone(), ttl, RData::A([192, 0, 2, 1].into()));
    let mut answer = Message::query(0, name.clone(), RecordType::A);
    answer.answers = vec![record(600), record(249)];
    answer.authorities = vec![record(100)];
    answer.additionals = vec![record(251)];
    age_answer(&mut answer, 250);
    let left = |records: &[Record]| records.iter().map(|record| record.ttl).collect::<Vec<_>>();
    assert_eq!(left(&answer.answers), [350, 0]);
    assert_eq!(left(&answer.authorities), [0]);
    assert_eq!(left(&answer.additionals), [1]);
}

#[test]
fn only_a_reply_to_the_very_question_answers_it() {
    let name = |text| Name::from_str(text).unwrap();
    let request = Message::query(7, name("www.example"), RecordType::A);
    let mut reply = request.clone();
    reply.header.response = true;
    let answered = |reply: &Message, id| answers(request.asked(), reply, id);
    assert!(answered(&reply, Some(7)));
    assert!(answered(&reply, None));
    let mut folded = reply.clone();
    folded.question.as_mut().unwrap().name = name("WWW.eXample");
    assert!(answered(&folded, Some(7)));

    let wrong: [(&str, fn(&mut Message)); 7] = [
        ("질의", |reply| reply.header.response = false),
        ("다른 opcode", |reply| reply.header.opcode = 4),
        ("다른 ID", |reply| reply.header.id = 8),
        ("다른 형", |reply| {
            reply.question.as_mut().unwrap().qtype = RecordType::AAAA
        }),
        ("다른 클래스", |reply| {
            reply.question.as_mut().unwrap().qclass = DnsClass(3)
        }),
        ("다른 이름", |reply| {
            reply.question.as_mut().unwrap().name = Name::from_str("www.example.com").unwrap();
        }),
        ("질문 없음", |reply| reply.question = None),
    ];
    for (what, change) in wrong {
        let mut reply = reply.clone();
        change(&mut reply);
        assert!(!answered(&reply, Some(7)), "{what}");
    }

    assert!(validate_response(&request, &reply, Some(7)).is_ok());
    let unasked = Message {
        question: None,
        ..request
    };
    assert!(validate_response(&unasked, &reply, Some(7)).is_err());
}
