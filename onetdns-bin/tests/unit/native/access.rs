use super::*;
use crate::resolver::testing::over;

#[test]
fn acl_denied_query_carries_prohibited_ede() {
    let srv = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(FixedRcode(ResponseCode::NoError.0)),
        60,
    )
    .behind(IpAcl::new(vec![], vec![], false));
    let ede_of = |resp: &Message| -> Option<u16> {
        resp.opt()
            .and_then(onetdns_proto::Edns::from_record)
            .and_then(|e| e.ede())
            .map(|(code, _)| code)
    };

    let mut req = q("denied.example.");
    req.additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let resp = srv.handle(&req, &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::Refused.0);
    assert_eq!(ede_of(&resp), Some(onetdns_proto::ede_code::PROHIBITED));

    let resp2 = srv.handle(&q("denied.example."), &ctx()).unwrap();
    assert_eq!(resp2.header.rcode, ResponseCode::Refused.0);
    assert!(resp2.opt().is_none());
}

#[test]
fn acl_deny_refuses() {
    let s = server("");
    s.set_acl(IpAcl::new(
        vec![],
        vec!["127.0.0.1/32".parse().unwrap()],
        true,
    ));
    let resp = s.handle(&q("x.test"), &ctx()).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::Refused.0);
}

#[test]
fn a_refused_query_is_recorded_by_its_name() {
    let (recorder, stats) = onetdns_control::channel(
        64,
        64,
        3600,
        onetdns_control::RecorderOpts {
            querylog: true,
            anonymize: None,
            ignored: vec!["ignored.example".into()],
            stats_retention_secs: 3600,
        },
        onetdns_control::PersistOpts::default(),
    );
    let s = server("").with_recorder(Some(recorder.clone()));
    s.set_acl(IpAcl::new(
        vec![],
        vec!["127.0.0.1/32".parse().unwrap()],
        true,
    ));
    s.handle(&q("ignored.example"), &ctx()).unwrap();
    let mut notify = Message::query(
        0x1234,
        ApName::from_str("ignored.example").unwrap(),
        RecordType::SOA,
    );
    notify.header.opcode = 4;
    s.handle(&notify, &ctx()).unwrap();
    s.handle(&q("shown.example"), &ctx()).unwrap();
    assert_eq!(wait_for_event(&stats, "shown.example.").action, "denied");
    assert_eq!(
        recorder.metrics().snapshot().total,
        1,
        "통계에서 뺀 이름의 거부 응답을 셌습니다"
    );
}

fn dropping_loopback() -> IpAcl {
    IpAcl::allow_all().with_drop(vec!["127.0.0.1/32".parse().unwrap()])
}

#[test]
fn acl_drop_answers_nothing_even_to_allowed_clients() {
    let s = server("");
    s.set_acl(
        IpAcl::new(vec!["127.0.0.0/8".parse().unwrap()], vec![], false)
            .with_drop(vec!["127.0.0.1/32".parse().unwrap()]),
    );
    assert!(
        s.handle(&q("x.test"), &ctx()).is_none(),
        "버린 클라이언트에게 답했습니다"
    );
    let mapped = RequestCtx {
        src: "[::ffff:127.0.0.1]:5555".parse().unwrap(),
        ..ctx()
    };
    assert!(
        s.handle(&q("x.test"), &mapped).is_none(),
        "IPv6 형태로 들어온 IPv4 주소를 놓쳤습니다"
    );
    assert!(
        s.drops_source(mapped.src.ip()),
        "질의를 읽기 전 검사에서 IPv6 형태로 들어온 IPv4 주소를 놓쳤습니다"
    );

    let mut update = Message::default();
    update.header.id = 0x77;
    update.header.opcode = 5;
    update.questions = vec![onetdns_proto::Question {
        name: ApName::from_str("example.com").unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    }];
    assert!(
        s.handle(&update, &ctx()).is_none(),
        "버린 클라이언트의 UPDATE 에 답했습니다"
    );
}

#[test]
fn acl_drop_withholds_cached_wire_answers() {
    let backend = fixed_answer_cache();
    let server = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "",
            "",
            BlockResponse::NxDomain,
        ))),
        backend,
        60,
    );
    let request = Message::query(0x0101, ApName::from_str("ok.example").unwrap(), ApRt::A);
    let packet = request.try_encode().unwrap();
    let mut out = onetdns_proto::Writer::with_limit(1232);
    server.answer_packet(&packet, &ctx(), &mut out, onetdns_runtime::Now::read());
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "대조군이 무효입니다. 허용된 클라이언트의 답이 담기지 않았습니다"
    );

    server.set_acl(dropping_loopback());
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_ne!(
        server.handle_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "담아 둔 답을 버린 클라이언트에게 내보냈습니다"
    );
    assert!(
        server.handle(&request, &ctx()).is_none(),
        "빠른 경로가 넘긴 질의에 느린 경로가 답했습니다"
    );
}

#[test]
fn acl_drop_withholds_authoritative_wire_answers() {
    let zone_text = "$ORIGIN fast.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\nwww IN A 192.0.2.9\n";
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        zone_text,
        "fast.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let authority = over(
        Arc::new(FixedAnswer),
        crate::resolver::layers::AuthorityLayer::new(store.clone()),
    );
    let server = NativeServer::over(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        authority,
        60,
    );
    let request = Message::query(
        0x4567,
        ApName::from_str("www.fast.test").unwrap(),
        RecordType::A,
    );
    let packet = request.try_encode().unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "대조군이 무효입니다. 허용된 클라이언트에게 권한 영역의 답이 나가지 않았습니다"
    );

    server.set_acl(dropping_loopback());
    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_ne!(
        server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "권한 영역의 답을 버린 클라이언트에게 내보냈습니다"
    );
    assert!(
        server.handle(&request, &ctx()).is_none(),
        "빠른 경로가 넘긴 질의에 느린 경로가 답했습니다"
    );
}

#[test]
fn acl_drop_withholds_zone_transfers() {
    let srv = server("").with_xfr(big_zone_store(10), vec!["127.0.0.0/8".parse().unwrap()]);
    srv.set_acl(dropping_loopback());
    let tcp = RequestCtx {
        transport: RtTransport::Do53Tcp,
        ..ctx()
    };
    let axfr = Message::query(7, ApName::from_str("big.test").unwrap(), ApRt(252));
    let mut emitted = 0usize;
    let (packet, mut writer) = (axfr.try_encode().unwrap(), onetdns_proto::Writer::new());
    let completed = srv.transfer(&packet, &tcp, Instant::now(), &mut writer, &mut |_| {
        emitted += 1;
        true
    });
    assert!(
        !completed,
        "버린 클라이언트의 영역 전송을 끝까지 보냈습니다"
    );
    assert_eq!(
        emitted, 0,
        "버린 클라이언트에게 영역 전송 응답을 보냈습니다"
    );
}

#[test]
fn acl_unlisted_drop_answers_nothing_outside_the_allow_list() {
    let acl = |allow: &str, deny: &str, drop_unlisted: bool| {
        IpAcl::new(
            vec![allow.parse().unwrap()],
            vec![deny.parse().unwrap()],
            false,
        )
        .with_unlisted_drop(drop_unlisted)
    };
    let s = server("");
    s.set_acl(acl("10.0.0.0/8", "192.0.2.0/24", false));
    let refused = s
        .handle(&q("x.test"), &ctx())
        .expect("대조군이 무효입니다: 끄면 거부 응답이 나가야 합니다");
    assert_eq!(refused.header.rcode, ResponseCode::Refused.0);

    s.set_acl(acl("10.0.0.0/8", "192.0.2.0/24", true));
    assert!(
        s.handle(&q("x.test"), &ctx()).is_none(),
        "규칙에 없는 클라이언트에게 답했습니다"
    );
    let mut update = Message::default();
    update.header.id = 0x78;
    update.header.opcode = 5;
    update.questions = vec![onetdns_proto::Question {
        name: ApName::from_str("example.com").unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    }];
    assert!(
        s.handle(&update, &ctx()).is_none(),
        "규칙에 없는 클라이언트의 UPDATE 에 답했습니다"
    );
    let mut packet = vec![0u8; 12];
    packet[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    packet[4..6].copy_from_slice(&2u16.to_be_bytes());
    packet.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
    assert!(Message::parse(&packet).is_err());
    assert!(
        s.handle_unparsable(&packet, &ctx()).is_none(),
        "규칙에 없는 클라이언트에게 FORMERR 를 보냈습니다"
    );

    s.set_acl(acl("127.0.0.0/8", "192.0.2.0/24", true));
    let answered = s
        .handle(&q("x.test"), &ctx())
        .expect("허용 목록의 클라이언트를 버렸습니다");
    assert_eq!(answered.header.rcode, ResponseCode::NoError.0);

    s.set_acl(acl("10.0.0.0/8", "127.0.0.0/8", true));
    let denied = s
        .handle(&q("x.test"), &ctx())
        .expect("거부 목록의 클라이언트를 버렸습니다");
    assert_eq!(denied.header.rcode, ResponseCode::Refused.0);
}

#[test]
fn a_refusal_names_the_rule_whatever_the_opcode() {
    let denied = server("");
    denied.set_acl(IpAcl::new(vec![], vec![], false));
    let throttled = server("");
    throttled.set_limiters(vec![Arc::new(AlwaysThrottle)]);
    for (server, expected) in [
        (denied, "access denied by ACL"),
        (throttled, "query rate limit exceeded"),
    ] {
        for opcode in [0, 4, 5] {
            let mut request = q("example.com.");
            request.header.opcode = opcode;
            request.questions[0].qtype = RecordType::SOA;
            let edns = onetdns_proto::Edns::default().try_to_record().unwrap();
            request.additionals.push(edns);
            let answer = server.handle(&request, &ctx()).unwrap();
            let edns = answer.opt().and_then(onetdns_proto::Edns::from_record);
            let (_, text) = edns.unwrap().ede().unwrap();
            assert_eq!(text, expected, "{opcode}");
        }
    }
}

#[test]
fn acl_unlisted_drop_with_client_ids_checks_the_id_before_any_answer() {
    use onetdns_dnssec::tsig;

    let secret = b"0123456789abcdef0123456789abcdef".to_vec();
    let known = tsig::TsigKey::new(ApName::from_str("query-key").unwrap(), secret.clone()).unwrap();
    let unknown = tsig::TsigKey::new(ApName::from_str("unknown-key").unwrap(), secret).unwrap();
    let mut signed = q("signed.test");
    tsig::sign_message(&mut signed, &unknown, onetdns_core::unix_now(), None).unwrap();
    let wire = signed.try_encode().unwrap();
    let anonymous = RequestCtx {
        raw: Some(&wire),
        ..ctx()
    };
    let acl = |drop_unlisted: bool| {
        IpAcl::new(vec![], vec![], false)
            .with_ids(vec!["vip".into()], vec![])
            .with_unlisted_drop(drop_unlisted)
    };

    let s = server("").with_tsig(vec![known], false);
    s.set_acl(acl(false));
    let error = s
        .handle(&signed, &anonymous)
        .expect("대조군이 무효입니다: TSIG 오류가 입장 단계보다 먼저 나가야 합니다");
    assert_eq!(error.header.rcode, 9);

    s.set_acl(acl(true));
    assert!(
        !s.drops_source("127.0.0.1".parse().unwrap()),
        "ID 를 보기 전에 주소만 보고 버렸습니다"
    );
    assert!(
        s.handle(&signed, &anonymous).is_none(),
        "규칙에 없는 클라이언트에게 TSIG 오류를 보냈습니다"
    );
    assert!(
        s.handle(&q("x.test"), &ctx()).is_none(),
        "규칙에 없는 클라이언트에게 답했습니다"
    );
    let vip = RequestCtx {
        transport: RtTransport::DoT,
        auth_identity: Some("vip"),
        ..ctx()
    };
    let answered = s
        .handle(&q("x.test"), &vip)
        .expect("허용된 ID 를 가진 클라이언트를 버렸습니다");
    assert_eq!(answered.header.rcode, ResponseCode::NoError.0);
}

#[test]
fn the_client_id_is_the_verified_identity_else_the_hardware_address_of_the_source() {
    let neighbors = crate::os::mac::MacCache::fixed(std::collections::HashMap::from([(
        "127.0.0.1".parse().unwrap(),
        onetdns_core::mac::MacText::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]),
    )]));
    let mut naming_mac = onetdns_config::Config::default();
    naming_mac.acl_deny_ids.push("02:00:00:00:00:00".into());
    neighbors.follow(&naming_mac).unwrap();
    let s = server("").with_mac_cache(neighbors);
    let identity = String::from("laptop");
    let verified = RequestCtx {
        transport: RtTransport::DoT,
        auth_identity: Some(&identity),
        ..ctx()
    };

    let client = s.identify(&verified, None);
    assert!(
        client.authenticated,
        "신원을 증명한 클라이언트는 인증된 클라이언트여야 합니다"
    );
    let id = client
        .client_id
        .as_deref()
        .expect("인증한 클라이언트는 ID 가 있어야 합니다");
    assert_eq!(
        id, "laptop",
        "인증한 신원이 이웃 표의 하드웨어 주소보다 먼저여야 합니다"
    );
    assert!(
        std::ptr::eq(id, identity.as_str()),
        "인증한 신원은 복사하지 않고 연결의 것을 빌려야 합니다"
    );

    let anonymous = s.identify(
        &RequestCtx {
            auth_identity: None,
            ..verified
        },
        None,
    );
    assert_eq!(
        (anonymous.client_id.as_deref(), anonymous.authenticated),
        (Some("aa:bb:cc:dd:ee:0f"), false),
        "신원이 없는 클라이언트는 이웃 표의 하드웨어 주소를 쓰고, 인증되지 않아야 합니다"
    );
    let unknown = RequestCtx {
        src: "127.0.0.2:5555".parse().unwrap(),
        ..ctx()
    };
    assert!(
        s.identify(&unknown, None).client_id.is_none(),
        "이웃 표에 없는 주소에는 ID 가 없어야 합니다"
    );
}

#[test]
fn a_trusted_relay_names_the_device_it_forwards_for() {
    let mut cfg = onetdns_config::Config::default();
    cfg.acl_deny_ids = vec!["aa:bb:cc:dd:ee:0f".into()];
    cfg.edns_mac_trusted = vec!["127.0.0.1/32".parse().unwrap()];
    let relay_mac = onetdns_core::mac::MacText::new([0x02, 0, 0, 0, 0, 1]);
    let neighbors = crate::os::mac::MacCache::fixed(std::collections::HashMap::from([
        ("127.0.0.1".parse().unwrap(), relay_mac),
        ("127.0.0.2".parse().unwrap(), relay_mac),
    ]));
    neighbors.follow(&cfg).unwrap();
    let s = server("").with_mac_cache(neighbors);
    s.set_acl(IpAcl::allow_all().with_ids(vec![], cfg.acl_deny_ids.clone()));
    let naming = |mac: &[u8]| {
        let mut query = q("x.test");
        let mut edns = Edns::default();
        edns.options
            .push((onetdns_proto::EDNS_CLIENT_MAC, mac.to_vec()));
        query.additionals.push(edns.try_to_record().unwrap());
        query
    };
    let denied = naming(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]);
    let from_relay = ctx();
    let elsewhere = RequestCtx {
        src: "127.0.0.2:5555".parse().unwrap(),
        ..ctx()
    };

    let client = s.identify(&from_relay, Some(&denied));
    assert_eq!(
        (
            client.client_id.as_deref(),
            client.client_id.map(|id| id.source()),
            client.authenticated
        ),
        (
            Some("aa:bb:cc:dd:ee:0f"),
            Some(onetdns_core::client::ClientSource::Relay),
            false
        ),
        "중계기가 알린 MAC 은 기기를 정하지만 인증된 신원은 아니어야 합니다"
    );
    let refused = s
        .handle(&denied, &from_relay)
        .expect("거부한 기기에도 응답 코드는 보내야 합니다");
    assert_eq!(
        refused.header.rcode,
        ResponseCode::Refused.0,
        "중계기가 전달한 질의는 중계기가 알린 기기의 규칙을 따라야 합니다"
    );
    assert_eq!(
        s.identify(&elsewhere, Some(&denied)).client_id.as_deref(),
        Some("02:00:00:00:00:01"),
        "믿지 않는 주소에서 온 질의는 출발지의 MAC 으로 찾아야 합니다"
    );
    let answered = s
        .handle(&denied, &elsewhere)
        .expect("믿지 않는 주소가 적은 MAC 때문에 질의를 버렸습니다");
    assert_eq!(answered.header.rcode, ResponseCode::NoError.0);
    assert_eq!(
        s.identify(&from_relay, Some(&naming(&[0xaa; 8])))
            .client_id
            .as_deref(),
        Some("02:00:00:00:00:01"),
        "6바이트가 아닌 옵션은 기기를 정하지 않아야 합니다"
    );
}

#[test]
fn a_policy_decides_before_the_filter_and_says_why() {
    use onetdns_policy::Action;
    use onetdns_proto::ede_code;

    for (action, rcode, code) in [
        (Action::Allow, ResponseCode::NoError, None),
        (
            Action::Block,
            ResponseCode::NXDomain,
            Some(ede_code::BLOCKED),
        ),
        (
            Action::Refuse,
            ResponseCode::Refused,
            Some(ede_code::PROHIBITED),
        ),
    ] {
        let server = server("||listed.test^");
        decide(&server, action);
        let mut request = q("listed.test.");
        let edns = onetdns_proto::Edns::default().try_to_record().unwrap();
        request.additionals.push(edns);
        let answer = server.handle(&request, &ctx()).unwrap();
        let ede = answer
            .opt()
            .and_then(onetdns_proto::Edns::from_record)
            .and_then(|edns| edns.ede())
            .map(|(code, _)| code);
        assert_eq!((answer.header.rcode, ede), (rcode.0, code));
    }
}

#[test]
fn harden_large_queries_drops_oversized() {
    let s = server("");
    update_features(&s, |features| features.harden_large_queries = true);

    let oversized_wire = vec![0u8; MAX_LARGE_QUERY_BYTES + 1];
    let mut oversized = ctx();
    oversized.raw = Some(&oversized_wire);
    assert!(
        s.handle(&q("example.com"), &oversized).is_none(),
        "한도 초과 질의는 응답 없이 폐기"
    );

    let normal_wire = vec![0u8; MAX_LARGE_QUERY_BYTES];
    let mut normal = ctx();
    normal.raw = Some(&normal_wire);
    assert!(
        s.handle(&q("example.com"), &normal).is_some(),
        "한도 이하 질의는 정상 처리"
    );
}
