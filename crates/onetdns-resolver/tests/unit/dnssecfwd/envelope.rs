use super::*;

#[test]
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
    asked.edns.get_or_insert_default().dnssec_ok = true;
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
    let anchors = Arc::new(onetdns_core::SnapshotCell::from_pointee(Vec::new()));
    let layer = ForwardValidateLayer::new(anchors, strict_policy());
    let asked_below = |request: &Message| {
        let asked = Mutex::new(Vec::new());
        let below = async |request: &Message| {
            asked.lock_recover().push(request.clone());
            ResolveOutcome::Failure(ResolveFailure::TransportExhausted)
        };
        wait(async |_| layer.resolve(request, below).await);
        asked.into_inner().unwrap()
    };
    let query = Message::query(7, name("a.test"), RecordType::A);
    for size in [None, Some(4096)] {
        let mut request = query.clone();
        request.edns = size.map(|udp_payload| Edns {
            udp_payload,
            ..Edns::default()
        });
        let mut expected = request.clone();
        expected.header.checking_disabled = true;
        expected.edns.get_or_insert_default().dnssec_ok = true;
        assert_eq!(asked_below(&request), [expected]);
    }
}

#[test]
fn an_answer_with_a_nameserver_rule_is_checked_and_stripped_like_any_other() {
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
    let canned = Canned {
        answers,
        asked: std::sync::atomic::AtomicUsize::new(0),
    };
    let anchors = Arc::new(onetdns_core::SnapshotCell::from_pointee(Vec::new()));
    let layer = ForwardValidateLayer::new(anchors, strict_policy());
    let checked = |request: &Message| {
        let below = async |request: &Message| {
            let answer = canned.resolve(request).unwrap();
            ResolveOutcome::NsRule(answer, onetdns_core::FilterVerdict::Drop)
        };
        wait(async |_| layer.resolve(request, below).await)
    };

    assert!(
        matches!(checked(&Message::query(7, owner, RecordType::A)),
            ResolveOutcome::NsRule(response, onetdns_core::FilterVerdict::Drop)
                if response.authorities.is_empty()),
        "DO 없이 물었는데 규칙과 함께 RRSIG 가 나갔습니다"
    );
    let unsigned = Message::query(8, name("unsigned.test"), RecordType::A);
    assert!(
        bogus(&checked(&unsigned)),
        "검증하지 못한 답이 규칙과 함께 올라갔습니다"
    );
}
