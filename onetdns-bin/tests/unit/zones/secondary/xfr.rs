use super::*;

fn paid(frames: impl IntoIterator<Item = usize>) -> Share {
    let share = onetdns_authority::budget::share();
    assert!(share.resize(0, frames.into_iter().sum()));
    share
}

#[test]
fn a_later_message_may_repeat_the_question_or_leave_it_out() {
    let origin = onetdns_proto::Name::from_str("repeat.test").unwrap();
    let query = crate::zones::secondary::axfr::build_axfr_query(&origin);
    let request = encode_xfr_request(query, None).unwrap();
    let mut asked = request.query.clone();
    asked.header.response = true;
    asked.header.authoritative = true;
    let mut other = asked.clone();
    other.questions[0].name = onetdns_proto::Name::from_str("other.test").unwrap();
    let mut empty = asked.clone();
    empty.questions.clear();
    let exchange = |messages: [&onetdns_proto::Message; 2]| {
        let prepared = PreparedXfrIo {
            query: request.query.clone(),
            request_mac: None,
            messages: messages
                .map(|message| XfrFrame {
                    wire: message.try_encode().unwrap().into_boxed_slice(),
                    received: unix_now(),
                })
                .into(),
            share: paid(messages.map(|message| message.try_encode().unwrap().len())),
        };
        let mut seen = 0;
        xfr_exchange_prepared(prepared, None, |_| {
            seen += 1;
            Ok(seen == 2)
        })
    };
    assert_eq!(exchange([&asked, &asked]), Ok(()), "질문을 되풀이한 메시지");
    assert_eq!(exchange([&asked, &empty]), Ok(()), "질문을 뺀 메시지");
    assert!(exchange([&asked, &other]).is_err(), "다른 질문을 단 메시지");
    assert!(exchange([&empty, &asked]).is_err(), "질문을 뺀 첫 메시지");
}

/// Frames wait for the closing SOA before they are verified; an hour-long transfer must not
/// fail its first frame's time check.
#[test]
fn a_frame_is_judged_by_when_it_arrived() {
    use onetdns_dnssec::tsig;
    let key = tsig::TsigKey::new(
        onetdns_proto::Name::from_str("xfr-key").unwrap(),
        vec![7; 32],
    )
    .unwrap();
    let origin = onetdns_proto::Name::from_str("frame.test").unwrap();
    let query = crate::zones::secondary::axfr::build_axfr_query(&origin);
    let request = encode_xfr_request(query, Some(&key)).unwrap();
    let request_mac = request.request_mac.unwrap();
    let signed = unix_now() - 3600;
    let mut response = request.query.clone();
    response.additionals.clear();
    response.header.response = true;
    response.header.authoritative = true;
    tsig::sign_message(&mut response, &key, signed, Some(&request_mac)).unwrap();
    let exchange = |received| {
        let prepared = PreparedXfrIo {
            query: request.query.clone(),
            request_mac: Some(request_mac.clone()),
            messages: vec![XfrFrame {
                wire: response.try_encode().unwrap().into_boxed_slice(),
                received,
            }],
            share: paid([response.try_encode().unwrap().len()]),
        };
        xfr_exchange_prepared(prepared, Some(&key), |_| Ok(true))
    };
    assert_eq!(exchange(signed + 1), Ok(()));
    let late = String::from(exchange(signed + 400).unwrap_err());
    assert!(
        late.ends_with("400 seconds behind ours"),
        "늦게 도착한 프레임은 도착 시각으로 거절합니다: {late}"
    );
}
