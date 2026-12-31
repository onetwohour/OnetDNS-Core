use super::*;

#[test]
fn the_age_an_http_cache_gave_comes_off_every_ttl_but_opt() {
    use onetdns_proto::{Edns, Name, RData, Record};
    let name = Name::from_str("www.example").unwrap();
    let mut answer = Message::query(0, name.clone(), RecordType::A);
    answer.answers.push(Record::new(
        name.clone(),
        600,
        RData::A([192, 0, 2, 1].into()),
    ));
    answer.authorities.push(Record::new(
        name.clone(),
        100,
        RData::A([192, 0, 2, 2].into()),
    ));
    let edns = Edns {
        dnssec_ok: true,
        ..Edns::default()
    };
    answer.additionals.push(edns.try_to_record().unwrap());
    let opt_ttl = answer.additionals[0].ttl;
    age_answer(&mut answer, 250);
    assert_eq!(
        (answer.answers[0].ttl, answer.authorities[0].ttl),
        (350, 0),
        "HTTP 캐시가 들고 있던 시간을 TTL 에서 빼지 않았습니다"
    );
    assert_eq!(answer.additionals[0].ttl, opt_ttl);
}

#[test]
fn only_a_reply_to_the_very_question_answers_it() {
    use onetdns_proto::{DnsClass, Name};
    let name = |text| Name::from_str(text).unwrap();
    let request = Message::query(7, name("www.example"), RecordType::A);
    let mut reply = request.clone();
    reply.header.response = true;
    let answered = |reply: &Message, id| answers(&request.questions[0], reply, id);
    assert!(answered(&reply, Some(7)));
    assert!(answered(&reply, None));
    let mut folded = reply.clone();
    folded.questions[0].name = name("WWW.eXample");
    assert!(answered(&folded, Some(7)));

    let wrong: [(&str, fn(&mut Message)); 8] = [
        ("질의", |reply| reply.header.response = false),
        ("다른 opcode", |reply| reply.header.opcode = 4),
        ("다른 ID", |reply| reply.header.id = 8),
        ("다른 형", |reply| {
            reply.questions[0].qtype = RecordType::AAAA
        }),
        ("다른 클래스", |reply| {
            reply.questions[0].qclass = DnsClass(3)
        }),
        ("다른 이름", |reply| {
            reply.questions[0].name = Name::from_str("www.example.com").unwrap();
        }),
        ("질문 없음", |reply| reply.questions.clear()),
        ("질문 둘", |reply| {
            let question = reply.questions[0].clone();
            reply.questions.push(question);
        }),
    ];
    for (what, change) in wrong {
        let mut reply = reply.clone();
        change(&mut reply);
        assert!(!answered(&reply, Some(7)), "{what}");
    }

    let mut twice = request.clone();
    twice.questions.push(request.questions[0].clone());
    assert!(validate_response(&request, &reply, Some(7)).is_ok());
    assert!(validate_response(&twice, &reply, Some(7)).is_err());
}
