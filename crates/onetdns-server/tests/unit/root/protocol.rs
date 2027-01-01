use super::*;

use onetdns_proto::Name;
use onetdns_resolver::backend::Base;

use crate::edns::OPT_NSID;

#[test]
fn an_unparsable_query_is_answered_with_formerr_behind_the_usual_gates() {
    let mut packet = vec![0u8; 12];
    packet[0..2].copy_from_slice(&0xbeefu16.to_be_bytes());
    packet[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    packet[4..6].copy_from_slice(&2u16.to_be_bytes());
    packet.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
    assert!(
        Message::parse(&packet).is_err(),
        "대조군이 무효입니다. 이 패킷은 파싱되면 안 됩니다"
    );

    let allowed = server("");
    let response = allowed
        .handle_unparsable(&packet, &ctx())
        .expect("읽지 못한 질의를 버렸습니다");
    assert_eq!(response.header.rcode, ResponseCode::FormErr.0);
    assert_eq!(response.header.id, 0xbeef);
    assert!(response.header.response);
    assert!(response.header.recursion_desired);
    assert!(response.questions.is_empty());

    let denied = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "",
            "",
            BlockResponse::NxDomain,
        ))),
        Base::from(Forwarder::new(
            vec![mock_upstream()],
            Duration::from_secs(2),
        )),
        60,
    )
    .behind(IpAcl::new(vec![], vec![], false));
    assert!(
        denied.handle_unparsable(&packet, &ctx()).is_none(),
        "거부한 클라이언트에게 서버가 있다고 알렸습니다"
    );

    let dropped = server("");
    dropped.set_acl(IpAcl::allow_all().with_drop(vec!["127.0.0.1/32".parse().unwrap()]));
    assert!(
        dropped.handle_unparsable(&packet, &ctx()).is_none(),
        "버린 클라이언트에게 서버가 있다고 알렸습니다"
    );
}

#[test]
fn edns_request_gets_an_opt_back_and_a_plain_one_does_not() {
    let srv = server("");
    update_features(&srv, |features| features.edns_buffer = EdnsBuffer(700));
    let ctx = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };
    let name = Name::from_str("allowed.test").unwrap();

    let mut with_edns = Message::query(1, name.clone(), RecordType::A);
    with_edns
        .additionals
        .push(Edns::default().try_to_record().unwrap());
    let response = srv.handle(&with_edns, &ctx).expect("응답이 없습니다");
    let opt = response.opt().expect("EDNS 질의인데 응답에 OPT가 없습니다");
    let echoed = Edns::from_record(opt).expect("OPT를 읽지 못했습니다");
    assert_eq!(echoed.version, 0, "응답 OPT의 버전 번호는 0이어야 합니다");
    assert_eq!(
        echoed.udp_payload, 700,
        "이 서버의 UDP 크기를 알려야 합니다"
    );

    let plain = Message::query(2, name, RecordType::A);
    let response = srv.handle(&plain, &ctx).expect("응답이 없습니다");
    assert!(
        response.opt().is_none(),
        "EDNS 없는 질의에 OPT를 붙이면 안 됩니다"
    );
}

#[test]
/// RFC 9619 forbids QDCOUNT above 1 in the response too, so BIND also clears it.
fn a_multi_question_query_gets_formerr_without_echoing_it() {
    let srv = server("");
    let ctx = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };

    let mut request = Message::query(1, Name::from_str("a.example.com").unwrap(), RecordType::A);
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

    let mut empty = Message::default();
    empty.header.id = 7;
    let response = srv.handle(&empty, &ctx).expect("응답이 없습니다");
    assert_eq!(response.header.rcode, ResponseCode::FormErr.0);
    assert!(response.questions.is_empty());
}

#[test]
fn unimplemented_opcodes_answer_not_implemented() {
    let srv = server("");
    let ctx = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };

    for opcode in [1u8, 2, 3, 6, 15] {
        let mut request = Message::query(1, Name::from_str("example.com").unwrap(), RecordType::A);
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
    let tcp = tcp_ctx();
    let zone_question = onetdns_proto::Question {
        name: Name::from_str("example.com").unwrap(),
        qtype: RecordType::SOA,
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
        qtype: RecordType::A,
        ..zone_question.clone()
    });
    assert_eq!(
        srv.handle(&notify, &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0
    );

    let mut axfr = Message::query(1, zone_question.name.clone(), RecordType(252));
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
        let mut m = Message::query(7, Name::from_str(name).unwrap(), RecordType::TXT);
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
/// RFC 8482. A DO client gets the conventional answer, as a made one has no RRSIG.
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
        .eq_ignore_case(&Name::from_str("any.test").unwrap()));
    match &answer.rdata {
        RData::Unknown(13, wire) => {
            assert_eq!(
                wire.as_slice(),
                b"\x07RFC8482\x00",
                "CPU는 RFC8482, OS는 빈 문자열"
            );
        }
        other => panic!("HINFO wire를 기대했습니다: {other:?}"),
    }

    let mut signed_query = query.clone();
    signed_query.additionals.push(Record {
        name: Name::root(),
        rtype: RecordType::OPT,
        class: DnsClass(1232),
        ttl: 0x0000_8000,
        rdata: RData::Unknown(RecordType::OPT.0, Vec::new()),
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
