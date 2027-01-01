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
    assert!(response.question.is_none());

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
    with_edns.edns = Some(Edns::default());
    let response = srv.handle(&with_edns, &ctx).expect("응답이 없습니다");
    let own = Edns {
        udp_payload: 700,
        ..Edns::default()
    };
    assert_eq!(response.edns, Some(own));

    let plain = Message::query(2, name, RecordType::A);
    let response = srv.handle(&plain, &ctx).expect("응답이 없습니다");
    assert!(
        response.edns.is_none(),
        "EDNS 없는 질의에 OPT를 붙이면 안 됩니다"
    );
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
fn an_update_or_a_notify_needs_the_soa_question_of_a_zone() {
    let srv = server("");
    let tcp = tcp_ctx();
    let mut update = Message::default();
    update.header.opcode = 5;
    assert_eq!(
        srv.handle(&update, &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0
    );

    let mut notify = Message::default();
    notify.header.opcode = 4;
    let name = Name::from_str("example.com").unwrap();
    notify.question = Some(onetdns_proto::Question::new(name, RecordType::A));
    assert_eq!(
        srv.handle(&notify, &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0
    );
}

#[test]
fn chaos_id_version_respects_hide_flags() {
    let mut feat = NativeFeatures::default();
    feat.server_identity = b"onetdns".to_vec();
    feat.server_version = b"onetdns".to_vec();
    let srv_open = server("").with_features(feat.clone());
    let ch = |name: &str| {
        let mut m = Message::query(7, Name::from_str(name).unwrap(), RecordType::TXT);
        m.question.as_mut().unwrap().qclass = DnsClass(3);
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
    query.question.as_mut().unwrap().qtype = RecordType::ANY;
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
    signed_query.edns.get_or_insert_default().dnssec_ok = true;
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
    edns.options.push(OPT_NSID, &[]);
    req.edns = Some(edns);
    let resp = s.handle(&req, &ctx()).unwrap();
    assert_eq!(resp.option(OPT_NSID), Some(&b"onetdns"[..]));
}
