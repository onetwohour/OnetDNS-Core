//! Around validation: what passes untouched, what goes upstream, and what reaches the client.

use super::*;

#[test]
/// Otherwise a diagnosis that turns validation off to see the original answer would be blocked
/// by this server's verdict.
fn checking_disabled_passes_through_untouched() {
    let mut answers = std::collections::HashMap::new();
    answers.insert(
        ("unsigned.test".to_string(), 1),
        unsigned_answer("unsigned.test"),
    );
    let canned = Arc::new(Canned {
        answers,
        asked: std::sync::atomic::AtomicUsize::new(0),
    });
    let layer = layer_without_anchors(canned.clone());

    let mut request = Message::query(7, name("unsigned.test"), RecordType::A);
    request.header.checking_disabled = true;
    let outcome = layer.resolve_outcome(&request);
    assert!(
        matches!(outcome, ResolveOutcome::Response(ref r) if r.answers.len() == 1),
        "CD=1인데 답을 막았습니다"
    );
    assert_eq!(
        canned.asked.load(Ordering::Relaxed),
        1,
        "CD=1인데 체인을 세우려 했습니다"
    );
}

#[test]
/// Upstream queries set DO, so signed answers come back. The branch that passes an error
/// response through and the validated branch go through the same stripping.
fn dnssec_records_do_not_reach_a_client_that_did_not_ask() {
    let owner = name("refused.test");
    let mut refused = Message::query(1, owner.clone(), RecordType::A);
    refused.header.response = true;
    refused.header.rcode = ResponseCode::Refused.0;
    refused.authorities.push(Record {
        name: owner.clone(),
        rtype: RecordType::RRSIG,
        class: DnsClass::IN,
        ttl: 60,
        rdata: RData::Unknown(RecordType::RRSIG.0, vec![0; 18]),
    });
    let mut answers = std::collections::HashMap::new();
    answers.insert(("refused.test".to_string(), 1), refused);
    let layer = layer_without_anchors(Arc::new(Canned {
        answers,
        asked: std::sync::atomic::AtomicUsize::new(0),
    }));

    let plain = Message::query(7, owner.clone(), RecordType::A);
    let ResolveOutcome::Response(response) = layer.resolve_outcome(&plain) else {
        panic!("오류 응답을 그대로 넘기지 않았습니다");
    };
    assert!(
        response.authorities.is_empty(),
        "DO 없이 물었는데 RRSIG 가 나갔습니다"
    );

    let mut asked = Message::query(8, owner, RecordType::A);
    set_dnssec_ok(&mut asked);
    let ResolveOutcome::Response(response) = layer.resolve_outcome(&asked) else {
        panic!("오류 응답을 그대로 넘기지 않았습니다");
    };
    assert_eq!(
        response.authorities.len(),
        1,
        "DO=1로 물었는데 RRSIG 를 걷어냈습니다"
    );
}

#[test]
/// Without root anchors, whether signatures exist cannot even be decided; passing the answer
/// would claim validation that never happened.
fn an_unbuildable_chain_is_not_answered() {
    let mut answers = std::collections::HashMap::new();
    answers.insert(
        ("unsigned.test".to_string(), 1),
        unsigned_answer("unsigned.test"),
    );
    let canned = Arc::new(Canned {
        answers,
        asked: std::sync::atomic::AtomicUsize::new(0),
    });
    let layer = layer_without_anchors(canned);

    let request = Message::query(7, name("unsigned.test"), RecordType::A);
    assert!(
        bogus(&layer.resolve_outcome(&request)),
        "체인을 구성하지 못했는데 답했습니다"
    );
}

#[test]
fn upstream_queries_carry_do_and_cd() {
    struct Spy(Mutex<Vec<(bool, bool)>>);
    impl Resolver for Spy {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let dnssec_ok = request
                .additionals
                .iter()
                .filter(|record| record.rtype == RecordType::OPT)
                .filter_map(Edns::from_record)
                .any(|edns| edns.dnssec_ok);
            self.0
                .lock_recover()
                .push((dnssec_ok, request.header.checking_disabled));
            None
        }
    }
    let spy = Arc::new(Spy(Mutex::new(Vec::new())));
    let layer = layer_without_anchors(spy.clone());
    let request = Message::query(7, name("a.test"), RecordType::A);
    let _ = layer.resolve_outcome(&request);
    let seen = spy.0.lock_recover().clone();
    assert_eq!(
        seen,
        vec![(true, true)],
        "업스트림 질의에 DO 또는 CD가 없습니다"
    );
}

#[test]
fn existing_opt_keeps_its_payload_size() {
    let mut request = Message::query(7, name("a.test"), RecordType::A);
    let edns = Edns {
        udp_payload: 4096,
        ..Edns::default()
    };
    request.additionals.push(edns.try_to_record().unwrap());
    set_dnssec_ok(&mut request);

    let found: Vec<Edns> = request
        .additionals
        .iter()
        .filter(|record| record.rtype == RecordType::OPT)
        .filter_map(Edns::from_record)
        .collect();
    assert_eq!(found.len(), 1, "OPT가 하나여야 합니다");
    assert!(found[0].dnssec_ok, "DO를 설정하지 않았습니다");
    assert_eq!(found[0].udp_payload, 4096, "요청이 알린 크기를 바꿨습니다");
}

#[test]
/// The response policy hands the answer to the clients the rule does not apply to.
fn an_answer_with_a_nameserver_rule_is_checked_and_stripped_like_any_other() {
    struct Ruled(Canned);
    impl Resolver for Ruled {
        fn resolve(&self, _request: &Message) -> Option<Message> {
            None
        }

        fn resolve_outcome(&self, request: &Message) -> ResolveOutcome {
            let answer = self.0.resolve(request).unwrap();
            ResolveOutcome::NsRule(answer, onetdns_core::FilterVerdict::Drop)
        }
    }
    let owner = name("refused.test");
    let mut refused = Message::query(1, owner.clone(), RecordType::A);
    refused.header.response = true;
    refused.header.rcode = ResponseCode::Refused.0;
    refused.authorities.push(Record {
        name: owner.clone(),
        rtype: RecordType::RRSIG,
        class: DnsClass::IN,
        ttl: 60,
        rdata: RData::Unknown(RecordType::RRSIG.0, vec![0; 18]),
    });
    let mut answers = std::collections::HashMap::new();
    answers.insert(("refused.test".to_string(), 1), refused);
    answers.insert(
        ("unsigned.test".to_string(), 1),
        unsigned_answer("unsigned.test"),
    );
    let layer = layer_without_anchors(Arc::new(Ruled(Canned {
        answers,
        asked: std::sync::atomic::AtomicUsize::new(0),
    })));

    assert!(
        matches!(layer.resolve_outcome(&Message::query(7, owner, RecordType::A)),
            ResolveOutcome::NsRule(response, onetdns_core::FilterVerdict::Drop)
                if response.authorities.is_empty()),
        "DO 없이 물었는데 규칙과 함께 RRSIG 가 나갔습니다"
    );
    let unsigned = Message::query(8, name("unsigned.test"), RecordType::A);
    assert!(
        bogus(&layer.resolve_outcome(&unsigned)),
        "검증하지 못한 답이 규칙과 함께 올라갔습니다"
    );
}
