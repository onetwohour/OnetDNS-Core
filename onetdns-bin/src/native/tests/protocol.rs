//! Message handling: malformed queries, EDNS, opcodes, CHAOS names, NSID, and DNSSEC records.

use super::*;

#[test]
/// Dropping it would leave the client waiting until its deadline before retrying. Parsing failed
/// before the normal path's two gates, so they are checked here; otherwise a refused client would
/// learn a server is there.
fn an_unparsable_query_is_answered_with_formerr_behind_the_usual_gates() {
    // The header claims two questions but holds one, so the parser rejects it.
    let mut packet = vec![0u8; 12];
    packet[0..2].copy_from_slice(&0xbeefu16.to_be_bytes());
    packet[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    packet[4..6].copy_from_slice(&2u16.to_be_bytes());
    packet.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
    assert!(
        Message::parse(&packet).is_err(),
        "대조군이 무효입니다. 이 패킷은 파싱되면 안 됩니다"
    );

    let allowed = server_with_chain("", |base| base);
    let response = allowed
        .handle_unparsable(&packet, &ctx())
        .expect("읽지 못한 질의를 버렸습니다");
    assert_eq!(response.header.rcode, ResponseCode::FormErr.0);
    assert_eq!(response.header.id, 0xbeef);
    assert!(response.header.response);
    assert!(response.header.recursion_desired);
    assert!(response.questions.is_empty());

    let denied = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "",
            "",
            BlockResponse::NxDomain,
        ))),
        Arc::new(IpAcl::new(vec![], vec![], false)),
        vec![],
        Arc::new(NativeBackend::forward(Forwarder::new(
            vec![mock_upstream()],
            Duration::from_secs(2),
        ))),
        60,
    );
    assert!(
        denied.handle_unparsable(&packet, &ctx()).is_none(),
        "거부한 클라이언트에게 서버가 있다고 알렸습니다"
    );

    let mut dropped = server_with_chain("", |base| base);
    dropped.acl = Arc::new(IpAcl::allow_all().with_drop(vec!["127.0.0.1/32".parse().unwrap()]));
    assert!(
        dropped.handle_unparsable(&packet, &ctx()).is_none(),
        "버린 클라이언트에게 서버가 있다고 알렸습니다"
    );
}

#[test]
/// The recursive resolver asks upstream with DO set either way, to hold signatures for clients that
/// want them; sending them to clients that did not ask only grows the response toward truncation.
/// DNSKEY and DS stay, since clients ask for them directly.
fn dnssec_records_go_only_to_clients_that_asked_for_them() {
    let name = ApName::from_str("signed.example").unwrap();
    let signed_response = || {
        let mut response = Message::query(1, name.clone(), ApRt::A);
        response.header.response = true;
        for (rtype, section) in [
            (ApRt::A, 0usize),
            (ApRt::RRSIG, 0),
            (ApRt::DNSKEY, 0),
            (ApRt::NSEC, 1),
            (ApRt::RRSIG, 1),
            (ApRt::DS, 1),
        ] {
            let record = ApRecord::new(
                name.clone(),
                60,
                ApRData::Unknown(rtype.0, vec![1, 2, 3, 4]),
            );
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
    let count = |message: &Message, rtype: ApRt| {
        message
            .answers
            .iter()
            .chain(message.authorities.iter())
            .filter(|record| record.rtype == rtype)
            .count()
    };

    let mut plain_request = Message::query(1, name.clone(), ApRt::A);
    plain_request.additionals.push(
        Edns::default()
            .try_to_record()
            .expect("OPT를 만들 수 있어야 합니다"),
    );
    assert!(!plain_request.dnssec_ok());
    let mut plain = signed_response();
    strip_dnssec_unless_requested(&plain_request, &mut plain);
    assert_eq!(count(&plain, ApRt::RRSIG), 0, "서명을 걷어내지 않았습니다");
    assert_eq!(
        count(&plain, ApRt::NSEC),
        0,
        "부재 증명을 걷어내지 않았습니다"
    );
    assert_eq!(count(&plain, ApRt::A), 1, "답까지 걷어냈습니다");
    assert_eq!(
        count(&plain, ApRt::DNSKEY),
        1,
        "직접 물을 수 있는 종류를 걷어냈습니다"
    );
    assert_eq!(
        count(&plain, ApRt::DS),
        1,
        "직접 물을 수 있는 종류를 걷어냈습니다"
    );

    // Signatures asked for are the answer, though the proof beside them is not.
    let mut signatures_request = plain_request.clone();
    signatures_request.questions[0].qtype = ApRt::RRSIG;
    let mut signatures = signed_response();
    strip_dnssec_unless_requested(&signatures_request, &mut signatures);
    assert_eq!(
        (
            count(&signatures, ApRt::RRSIG),
            count(&signatures, ApRt::NSEC)
        ),
        (1, 0),
        "직접 물은 서명만 남겨야 합니다"
    );

    // Control: a DO client gets them, so stripping cannot be unconditional.
    let mut do_request = Message::query(1, name.clone(), ApRt::A);
    let mut edns = Edns::default();
    edns.dnssec_ok = true;
    do_request
        .additionals
        .push(edns.try_to_record().expect("OPT를 만들 수 있어야 합니다"));
    assert!(do_request.dnssec_ok());
    let mut asked = signed_response();
    strip_dnssec_unless_requested(&do_request, &mut asked);
    assert_eq!(
        count(&asked, ApRt::RRSIG),
        2,
        "물어본 쪽의 서명을 걷어냈습니다"
    );
    assert_eq!(
        count(&asked, ApRt::NSEC),
        1,
        "물어본 쪽의 증명을 걷어냈습니다"
    );
}

#[test]
/// RFC 6891 makes both MUST. Without it the peer assumes no EDNS and drops to 512 bytes, losing
/// room for cookies, NSID, padding, and EDE; adding one to a plain request makes old clients reject
/// the response.
fn edns_request_gets_an_opt_back_and_a_plain_one_does_not() {
    let srv = server("");
    let ctx = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };
    let name = ApName::from_str("allowed.test").unwrap();

    let mut with_edns = Message::query(1, name.clone(), ApRt::A);
    with_edns
        .additionals
        .push(Edns::default().try_to_record().unwrap());
    let response = srv.handle(&with_edns, &ctx).expect("응답이 없습니다");
    let opt = response.opt().expect("EDNS 질의인데 응답에 OPT가 없습니다");
    let echoed = Edns::from_record(opt).expect("OPT를 읽지 못했습니다");
    assert_eq!(echoed.version, 0, "응답 OPT의 버전 번호는 0이어야 합니다");
    assert!(
        echoed.udp_payload >= 512,
        "이 서버의 UDP 크기를 알려야 합니다: {}",
        echoed.udp_payload
    );

    let plain = Message::query(2, name, ApRt::A);
    let response = srv.handle(&plain, &ctx).expect("응답이 없습니다");
    assert!(
        response.opt().is_none(),
        "EDNS 없는 질의에 OPT를 붙이면 안 됩니다"
    );
}

#[test]
/// RFC 9619 forbids QDCOUNT above 1 for opcode 0, and the response is opcode 0 too, so echoing the
/// question section would break the same rule. BIND clears it here as well.
fn a_multi_question_query_gets_formerr_without_echoing_it() {
    let srv = server("");
    let ctx = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };

    let mut request = Message::query(1, ApName::from_str("a.example.com").unwrap(), ApRt::A);
    let second = request.questions[0].clone();
    request.questions.push(second);

    let response = srv.handle(&request, &ctx).expect("응답이 없습니다");
    assert_eq!(
        response.header.rcode,
        ResponseCode::FormErr.0,
        "질문이 둘이면 FORMERR입니다"
    );
    assert!(
        response.questions.is_empty(),
        "1보다 큰 QDCOUNT를 그대로 돌려주면 응답이 같은 규칙을 어깁니다"
    );

    // A query with no question takes the same branch, so clearing must be harmless.
    let mut empty = Message::default();
    empty.header.id = 7;
    let response = srv.handle(&empty, &ctx).expect("응답이 없습니다");
    assert_eq!(response.header.rcode, ResponseCode::FormErr.0);
    assert!(response.questions.is_empty());
}

#[test]
/// FORMERR means the request is broken, so the sender fixes and resends it. An unknown opcode means
/// the request is fine but this server cannot do it, and diagnostics need to tell the two apart.
fn unimplemented_opcodes_answer_not_implemented() {
    let srv = server("");
    let ctx = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };

    for opcode in [1u8, 2, 3, 6, 15] {
        let mut request = Message::query(1, ApName::from_str("example.com").unwrap(), ApRt::A);
        request.header.opcode = opcode;
        let response = srv.handle(&request, &ctx).expect("응답이 없습니다");
        assert_eq!(
            response.header.rcode,
            ResponseCode::NotImp.0,
            "opcode {opcode}에 NOTIMP가 아닌 답을 냈습니다"
        );
        assert_eq!(
            response.header.opcode, opcode,
            "opcode {opcode}를 그대로 되돌려야 합니다"
        );
    }

    let empty = Message::default();
    assert_eq!(
        srv.handle(&empty, &ctx)
            .expect("응답이 없습니다")
            .header
            .rcode,
        ResponseCode::FormErr.0,
        "질문이 없는 QUERY는 FORMERR로 남아야 합니다"
    );
}

#[test]
fn special_opcodes_require_exactly_one_well_formed_zone_question() {
    let srv = server("");
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let zone_question = onetdns_proto::Question {
        name: ApName::from_str("example.com").unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    };

    let mut update = Message::default();
    update.header.opcode = 5;
    update.questions = vec![zone_question.clone(), zone_question.clone()];
    assert_eq!(
        srv.handle(&update, &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0
    );

    let mut notify = Message::default();
    notify.header.opcode = 4;
    notify.questions.push(onetdns_proto::Question {
        qtype: ApRt::A,
        ..zone_question.clone()
    });
    assert_eq!(
        srv.handle(&notify, &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0
    );

    let mut axfr = Message::query(1, zone_question.name.clone(), ApRt(252));
    axfr.questions.push(zone_question);
    let responses = srv.handle_multi(&axfr, &tcp).unwrap();
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].header.rcode, ResponseCode::FormErr.0);
}

#[test]
fn chaos_id_version_respects_hide_flags() {
    let mut feat = NativeFeatures::default();
    feat.server_identity = b"onetdns".to_vec();
    feat.server_version = b"onetdns".to_vec();
    let srv_open = server("").with_features(feat.clone());
    let ch = |name: &str| {
        let mut m = Message::query(7, ApName::from_str(name).unwrap(), ApRt::TXT);
        m.questions[0].qclass = DnsClass(3);
        m
    };
    let resp = srv_open.handle(&ch("version.server"), &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(
        resp.answers.iter().any(|r| r.rtype == RecordType::TXT),
        "version.server TXT 응답"
    );

    let mut hidden = feat.clone();
    hidden.hide_identity = true;
    hidden.hide_version = true;
    let (recorder, stats) = onetdns_control::channel(
        256,
        256,
        0,
        onetdns_control::RecorderOpts {
            querylog: true,
            anonymize: None,
            ignored: Vec::new(),
            stats_retention_secs: 0,
        },
        onetdns_control::PersistOpts::default(),
    );
    let srv_hidden = server("")
        .with_features(hidden)
        .with_recorder(Some(recorder));
    assert_eq!(
        srv_hidden
            .handle(&ch("version.server"), &ctx())
            .unwrap()
            .header
            .rcode,
        ResponseCode::Refused.0,
        "hide_version → REFUSED"
    );
    assert_eq!(
        srv_hidden
            .handle(&ch("id.server"), &ctx())
            .unwrap()
            .header
            .rcode,
        ResponseCode::Refused.0,
        "hide_identity → REFUSED"
    );
    for _ in 0..200 {
        if stats.metrics.snapshot().total >= 2 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let snapshot = stats.metrics.snapshot();
    assert_eq!(
        (snapshot.refused, snapshot.resolved),
        (2, 0),
        "숨긴 CHAOS 질의를 거절로 세지 않았습니다"
    );
}

#[test]
/// A full ANY answer invites amplification. RFC 8482 lists only three ways to not answer and
/// otherwise requires the standard algorithm, so a synthesized HINFO is the specified form, not a
/// refusal.
///
/// Clients with DO set get the conventional answer: a signed zone would need RRSIGs, and a
/// synthesized record has none.
fn any_query_answers_with_the_minimal_hinfo() {
    let s = server("");
    let mut query = q("any.test");
    query.questions[0].qtype = RecordType::ANY;
    let resp = s.handle(&query, &ctx()).unwrap();

    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(!resp.header.truncated, "잘린 것이 아니라 이것이 답이다");
    assert_eq!(resp.answers.len(), 1, "RRSet 하나만 실는다");
    let answer = &resp.answers[0];
    assert_eq!(answer.rtype, RecordType(13), "HINFO");
    assert!(answer
        .name
        .eq_ignore_case(&ApName::from_str("any.test").unwrap()));
    match &answer.rdata {
        ApRData::Unknown(13, wire) => {
            assert_eq!(
                wire.as_slice(),
                b"\x07RFC8482\x00",
                "CPU는 RFC8482, OS는 빈 문자열"
            );
        }
        other => panic!("HINFO wire를 기대했습니다: {other:?}"),
    }

    // With DO, no synthesis; no any.test zone exists here, so it takes the conventional path.
    let mut signed_query = query.clone();
    signed_query.additionals.push(ApRecord {
        name: ApName::root(),
        rtype: ApRt::OPT,
        class: DnsClass(1232),
        ttl: 0x0000_8000,
        rdata: ApRData::Unknown(ApRt::OPT.0, Vec::new()),
    });
    let resp = s.handle(&signed_query, &ctx()).unwrap();
    assert!(
        resp.answers
            .iter()
            .all(|record| record.rtype != RecordType(13)),
        "DO를 설정한 질의에는 합성 HINFO를 주지 않는다"
    );
}

#[test]
fn nsid_attached_to_response() {
    let s = server("");
    update_features(&s, |features| features.nsid = Some(b"onetdns".to_vec()));

    let mut req = q("allowed.test");
    let mut edns = Edns::default();
    edns.options.push((OPT_NSID, Vec::new()));
    req.additionals.push(edns.try_to_record().unwrap());
    let resp = s.handle(&req, &ctx()).unwrap();
    let opt = resp.opt().expect("OPT 부착");
    let edns = Edns::from_record(opt).unwrap();
    assert!(edns
        .options
        .iter()
        .any(|(c, v)| *c == OPT_NSID && v == b"onetdns"));
}

#[test]
fn dnssec_bogus_counter_accumulates() {
    let name = onetdns_proto::Name::from_str("dnssec-failed.example").unwrap();
    let before = DNSSEC_BOGUS_TOTAL.load(Ordering::Relaxed);
    note_dnssec_bogus(&name);
    note_dnssec_bogus(&name);
    assert_eq!(
        DNSSEC_BOGUS_TOTAL.load(Ordering::Relaxed),
        before + 2,
        "bogus 발생마다 누적"
    );
}
