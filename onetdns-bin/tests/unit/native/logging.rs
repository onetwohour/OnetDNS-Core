//! What the query log and dnstap record about each answer.

use super::*;
use onetdns_core::test_scratch::ScratchDir;

#[test]
/// The same name under an ordinary block rule must get an answer, which shows the silence comes
/// from the rule. A log entry with the block response's code would make the operator believe the
/// client received that answer.
fn filter_noresponse_answers_nothing_and_logs_the_drop() {
    let blocked = server("||quiet.test^\n")
        .handle(&q("quiet.test"), &ctx())
        .expect("대조군이 무효입니다: 일반 차단 규칙은 답해야 합니다");
    assert_eq!(blocked.header.rcode, ResponseCode::NXDomain.0);

    let (recorder, stats) = querylog_recorder();
    let s = server("||quiet.test^$dnsrewrite=NORESPONSE\n").with_recorder(Some(recorder));
    assert!(
        s.handle(&q("quiet.test"), &ctx()).is_none(),
        "무응답 규칙에 걸린 이름에 답했습니다"
    );
    assert!(
        s.handle(&q("www.quiet.test"), &ctx()).is_none(),
        "무응답 규칙에 걸린 이름의 하위 이름에 답했습니다"
    );
    let other = s
        .handle(&q("other.test"), &ctx())
        .expect("규칙에 없는 이름에 답하지 않았습니다");
    assert_eq!(other.header.rcode, ResponseCode::NoError.0);

    let event = wait_for_event(&stats, "quiet.test.");
    assert_eq!(event.action, "blocked");
    assert_eq!(event.rcode, "DROPPED");
    assert_eq!(event.reason, "FILTER_BLOCKED");
    assert_eq!(event.rule, "quiet.test");
}

#[test]
fn a_failure_on_a_client_route_is_logged_as_that_route() {
    let (recorder, stats) = querylog_recorder();
    let s = server("")
        .with_client_upstreams(vec![ClientUpstream::new(
            vec!["127.0.0.1/32".parse().unwrap()],
            vec![],
            vec!["route".to_string()],
            Arc::new(FixedRcode(ResponseCode::ServFail.0)),
        )])
        .with_recorder(Some(recorder));
    let response = s.handle(&q("route-fail.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::ServFail.0);
    let event = wait_for_event(&stats, "route-fail.test.");
    assert!(
        event.detail.ends_with("backend=client_route"),
        "클라이언트 경로의 실패는 그 경로의 실패로 기록되어야 합니다: {}",
        event.detail
    );
}

/// Swaps an engine in, as a reload would, while a query resolves. Names under `failed.` get
/// SERVFAIL, which is logged on a path of its own.
struct ReloadWhileResolving {
    filter: Arc<SharedFilter>,
    next: Arc<BlockEngine>,
}

impl Resolver for ReloadWhileResolving {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.filter.store(self.next.clone());
        if request
            .questions
            .first()?
            .name
            .to_ascii_lower()
            .starts_with("failed.")
        {
            FixedRcode(ResponseCode::ServFail.0).resolve(request)
        } else {
            FixedAnswer.resolve(request)
        }
    }
}

#[test]
fn a_query_is_logged_with_the_client_entry_it_matched() {
    let engine = BlockEngine::empty(BlockResponse::NxDomain).with_clients(vec![
        onetdns_filter::ClientPolicy::new(vec!["127.0.0.1/32".parse().unwrap()], &[], &[], false)
            .named("Home"),
    ]);
    let (recorder, stats) = querylog_recorder();
    let s = NativeServer::new(
        Arc::new(SharedFilter::new(Arc::new(engine))),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(FixedAnswer),
        60,
    )
    .with_recorder(Some(recorder));
    s.handle(&q("home.test"), &ctx()).unwrap();
    let event = wait_for_event(&stats, "home.test.");
    assert_eq!(
        event.profile,
        Some(("Home".into(), onetdns_core::ClientSource::Address))
    );
}

#[test]
/// A reload can land while a query resolves, and the new engine may log the client differently.
fn a_query_is_logged_as_the_engine_that_judged_it_says() {
    let engine = |ignore_querylog| {
        Arc::new(
            BlockEngine::empty(BlockResponse::NxDomain).with_clients(vec![
                onetdns_filter::ClientPolicy::new(
                    vec!["127.0.0.1/32".parse().unwrap()],
                    &[],
                    &[],
                    false,
                )
                .with_log_flags(ignore_querylog, false),
            ]),
        )
    };
    let quiet = engine(true);
    let filter = Arc::new(SharedFilter::new(quiet.clone()));
    let reload = ReloadWhileResolving {
        filter: filter.clone(),
        next: engine(false),
    };
    let (recorder, stats) = querylog_recorder();
    let s = NativeServer::new(
        filter.clone(),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(reload),
        60,
    )
    .with_recorder(Some(recorder));
    for name in ["answered.test", "failed.test"] {
        filter.store(quiet.clone());
        s.handle(&q(name), &ctx()).unwrap();
    }
    s.handle(&q("after.test"), &ctx()).unwrap();

    wait_for_event(&stats, "after.test.");
    let logged: Vec<String> = stats
        .recent(8)
        .iter()
        .filter_map(|event| event.name.as_ref().map(ApName::to_string))
        .collect();
    assert_eq!(
        logged,
        ["after.test."],
        "판정한 엔진이 질의 기록에서 뺀 질의는 기록되지 않아야 합니다"
    );
}

#[test]
/// A query of a type the rule has no records for gets none, so only the detail shows the target.
fn rewrite_log_names_the_rule_target() {
    let (recorder, stats) = querylog_recorder();
    let s = server("||rw.test^$dnsrewrite=192.0.2.7\n").with_recorder(Some(recorder));
    s.handle(&q("a.rw.test"), &ctx()).unwrap();
    let aaaa = Message::query(
        0x1234,
        ApName::from_str("aaaa.rw.test").unwrap(),
        RecordType::AAAA,
    );
    let response = s.handle(&aaaa, &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    assert!(response.answers.is_empty());

    for (name, answers) in [("a.rw.test.", "A 192.0.2.7"), ("aaaa.rw.test.", "")] {
        let event = wait_for_event(&stats, name);
        assert_eq!(event.action, "rewritten", "{name}");
        assert_eq!(event.answers, answers, "{name}");
        assert_eq!(event.detail, "A 192.0.2.7", "{name}");
    }
}

#[test]
/// The structured path records a query before the transport encodes the response.
fn structured_responses_log_the_size_that_went_out() {
    let (recorder, stats) = querylog_recorder();
    let s = server("||blocked.test^\n").with_recorder(Some(recorder));
    let mut sizes = Vec::new();
    for name in ["blocked.test", "other.test"] {
        let mut out = Stream::open();
        assert!(s.respond(&q(name), &ctx(), Instant::now(), &mut out));
        sizes.push((name, out.wire.len()));
    }
    let mut out = Stream::open();
    assert!(s.handle_stream(&q("stream.test"), &ctx(), &mut out));
    sizes.push(("stream.test", out.wire.len()));
    for (name, size) in sizes {
        let event = wait_for_event(&stats, &format!("{name}."));
        assert_eq!(
            usize::from(event.response_size),
            size,
            "{name} 의 기록에 보낸 응답 크기가 없습니다"
        );
    }
}

#[test]
/// The client got TC and none of the answers, and asks again over TCP.
fn a_response_the_transport_cut_is_logged_truncated_without_answers() {
    let (recorder, stats) = querylog_recorder();
    let s = server("||cut.test^$dnsrewrite=192.0.2.7\n").with_recorder(Some(recorder));
    let request = q("cut.test");
    let mut wire = onetdns_proto::Writer::new();
    // Fits the question but not the answer.
    let mut out = onetdns_runtime::Datagram::within(&request, &mut wire, 40);
    assert!(s.respond(&request, &ctx(), Instant::now(), &mut out));
    let sent = Message::parse(&wire.buf).unwrap();
    assert!(
        sent.header.truncated && sent.answers.is_empty(),
        "대조군이 무효입니다: 응답이 잘리지 않았습니다"
    );

    let event = wait_for_event(&stats, "cut.test.");
    assert_ne!(
        event.flags & onetdns_control::flag::TRUNCATED,
        0,
        "잘린 응답의 기록에 TC 가 없습니다"
    );
    assert_eq!(
        event.answers, "",
        "클라이언트가 받지 못한 답이 기록에 남았습니다"
    );
    assert_eq!(usize::from(event.response_size), wire.buf.len());
}

#[test]
/// dnstap gets the bytes the client got, not the response before the transport cut it.
fn dnstap_logs_the_response_as_it_went_out() {
    let dir = ScratchDir::new();
    let path = dir.join("tap.fstrm");
    let s = server("||cut.test^$dnsrewrite=192.0.2.7\n");
    update_features(&s, |features| {
        features.dnstap = Some(Arc::new(
            onetdns_control::DnstapWriter::create(&path, "test").unwrap(),
        ));
    });
    let request = q("cut.test");
    let whole = s.handle(&request, &ctx()).unwrap().try_encode().unwrap();
    let mut wire = onetdns_proto::Writer::new();
    let mut out = onetdns_runtime::Datagram::within(&request, &mut wire, 40);
    assert!(s.respond(&request, &ctx(), Instant::now(), &mut out));
    assert_ne!(
        wire.buf, whole,
        "대조군이 무효입니다: 응답이 잘리지 않았습니다"
    );

    let holds = |file: &[u8], wire: &[u8]| file.windows(wire.len()).any(|bytes| bytes == wire);
    let deadline = Instant::now() + Duration::from_secs(10);
    let logged = loop {
        let file = std::fs::read(&path).unwrap_or_default();
        if holds(&file, &wire.buf) || Instant::now() > deadline {
            break file;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    drop(s);
    assert!(
        holds(&logged, &wire.buf),
        "dnstap 에 클라이언트가 받은 응답이 없습니다"
    );
    assert!(
        !holds(&logged, &whole),
        "dnstap 에 클라이언트가 받지 못한 답이 남았습니다"
    );
}
