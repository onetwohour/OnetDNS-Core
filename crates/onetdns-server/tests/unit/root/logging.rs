use super::*;

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::udp_server;
use onetdns_proto::{Name, EDNS_COOKIE};
use onetdns_resolver::cache::MAX_LARGE_QUERY_BYTES;
use onetdns_security::CookieKeeper;

#[test]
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
    let route = client_route(
        vec!["127.0.0.1/32".parse().unwrap()],
        vec![],
        Arc::new(FixedRcode(ResponseCode::ServFail.0)),
    );
    let s =
        server_over("", routed(Arc::new(FixedAnswer), vec![route])).with_recorder(Some(recorder));
    let response = s.handle(&q("route-fail.test"), &ctx()).unwrap();
    assert_eq!(response.header.rcode, ResponseCode::ServFail.0);
    let event = wait_for_event(&stats, "route-fail.test.");
    assert!(
        event.detail.ends_with("backend=client_route"),
        "클라이언트 경로의 실패는 그 경로의 실패로 기록되어야 합니다: {}",
        event.detail
    );
}

struct ReloadWhileResolving {
    filter: Arc<SnapshotCell<BlockEngine>>,
    next: Arc<BlockEngine>,
}

impl Resolver for ReloadWhileResolving {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.filter.store(self.next.clone());
        if request
            .question
            .as_ref()?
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
    let s = NativeServer::over(
        Arc::new(SnapshotCell::new(Arc::new(engine))),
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
    let filter = Arc::new(SnapshotCell::new(quiet.clone()));
    let reload = ReloadWhileResolving {
        filter: filter.clone(),
        next: engine(false),
    };
    let (recorder, stats) = querylog_recorder();
    let s = NativeServer::over(filter.clone(), Arc::new(reload), 60).with_recorder(Some(recorder));
    for name in ["answered.test", "failed.test"] {
        filter.store(quiet.clone());
        s.handle(&q(name), &ctx()).unwrap();
    }
    s.handle(&q("after.test"), &ctx()).unwrap();

    wait_for_event(&stats, "after.test.");
    let logged: Vec<String> = stats
        .recent(8)
        .iter()
        .filter_map(|event| event.name.as_ref().map(Name::to_string))
        .collect();
    assert_eq!(
        logged,
        ["after.test."],
        "판정한 엔진이 질의 기록에서 뺀 질의는 기록되지 않아야 합니다"
    );
}

#[test]
fn rewrite_log_names_the_rule_target() {
    let (recorder, stats) = querylog_recorder();
    let s = server("||rw.test^$dnsrewrite=192.0.2.7\n").with_recorder(Some(recorder));
    s.handle(&q("a.rw.test"), &ctx()).unwrap();
    let aaaa = Message::query(
        0x1234,
        Name::from_str("aaaa.rw.test").unwrap(),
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
fn structured_responses_log_the_size_that_went_out() {
    let (recorder, stats) = querylog_recorder();
    let s = server("||blocked.test^\n").with_recorder(Some(recorder));
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let mut lane = TestLane::new(&s, &poller);
    let sizes = ["blocked.test", "other.test"].map(|name| {
        lane.submit(&q(name));
        lane.finish();
        let sent = lane.out.sent.pop().unwrap();
        (name, sent.try_encode().unwrap().len())
    });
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
fn a_response_the_transport_cut_is_logged_truncated_without_answers() {
    let (recorder, stats) = querylog_recorder();
    let s = server("||cut.test^$dnsrewrite=192.0.2.7\n").with_recorder(Some(recorder));
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let mut lane = TestLane::new(&s, &poller);
    lane.writer.limit_to(40);
    lane.submit(&q("cut.test"));
    let sent = lane.out.sent.remove(0);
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
    assert_eq!(usize::from(event.response_size), lane.writer.buf.len());
}

#[test]
fn dnstap_logs_the_response_as_it_went_out() {
    let dir = ScratchDir::new();
    let path = dir.join("tap.fstrm");
    let s = server("||cut.test^$dnsrewrite=192.0.2.7\n||blocked.test^\n");
    update_features(&s, |features| {
        features.chains = Arc::new(fixed_answer_cache().into());
        features.dnstap = Some(Arc::new(
            onetdns_control::DnstapWriter::create(&path, "test").unwrap(),
        ));
        features.cookies.keeper = Some(Arc::new(CookieKeeper::from_secret(&[3; 16])));
    });
    let request = q("cut.test");
    let whole = s.handle(&request, &ctx()).unwrap().try_encode().unwrap();
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let mut lane = TestLane::new(&s, &poller);
    lane.writer.limit_to(40);
    lane.submit(&request);
    let cut = lane.writer.buf.clone();
    assert_ne!(cut, whole, "대조군이 무효입니다: 응답이 잘리지 않았습니다");

    lane.writer.limit_to(1232);
    lane.submit(&q("lane.test"));
    lane.finish();
    let answered = lane.out.sent[1].try_encode().unwrap();
    let mut again = q("lane.test");
    again.header.id ^= 1;
    lane.submit(&again);
    let hit = lane.writer.buf.clone();
    lane.submit(&q("blocked.test"));
    let blocked = lane.writer.buf.clone();
    let mut malformed = q("lane.test");
    let options = &mut malformed.edns.get_or_insert_default().options;
    options.push(EDNS_COOKIE, &[1]);
    lane.submit(&malformed);
    let refused = lane.writer.buf.clone();
    drop(lane);

    let holds = |file: &[u8], wire: &[u8]| file.windows(wire.len()).any(|bytes| bytes == wire);
    let holds_all = |file: &[u8]| {
        let mut sent = [&cut, &answered, &hit, &blocked, &refused].into_iter();
        sent.all(|wire| holds(file, wire))
    };
    let deadline = Instant::now() + onetdns_core::test_time::WAIT;
    let logged = loop {
        let file = std::fs::read(&path).unwrap_or_default();
        if holds_all(&file) || Instant::now() > deadline {
            break file;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    drop(s);
    assert!(
        holds_all(&logged),
        "dnstap 에 클라이언트가 받은 응답이 없습니다"
    );
    assert!(
        !holds(&logged, &whole),
        "dnstap 에 클라이언트가 받지 못한 답이 남았습니다"
    );
}

#[test]
fn a_cache_lookup_is_counted_once_whether_it_hits_or_not() {
    let (recorder, stats) = querylog_recorder();
    let chain = fixed_answer_cache();
    let server = server_over("", chain).with_recorder(Some(recorder));
    for name in ["looked.example", "LOOKED.example"] {
        server.handle(&q(name), &ctx()).unwrap();
    }
    for name in ["lane.example", "LANE.example"] {
        let packet = q(name).try_encode().unwrap();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        server.answer_packet(&packet, &ctx(), &mut out, onetdns_runtime::Now::read());
    }
    let counted = stats.metrics.snapshot();
    assert_eq!((counted.cache_lookups, counted.cache_hits), (4, 2));
    let flags = |name| wait_for_event(&stats, name).flags;
    assert_eq!(flags("LANE.example."), flags("LOOKED.example."));
    assert_ne!(flags("LANE.example."), flags("lane.example."));
}

fn withholding_upstream() -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), |request| {
        let hidden = Name::from_str("hidden.test").unwrap();
        let rdata = match request.asked().name.to_ascii_lower().as_str() {
            "alias.test" => RData::Cname(hidden),
            "private.test" => RData::A(Ipv4Addr::new(10, 0, 0, 1)),
            _ => RData::A(Ipv4Addr::new(7, 7, 7, 7)),
        };
        onetdns_core::test_sockets::answer_for(request, rdata)
    })
}

fn decide_on_answer(server: &NativeServer, code: u32) {
    let hook = format!(
        "(module (memory (export \"memory\") 1)
            (func (export \"alloc\") (param i32) (result i32) (i32.const 1024))
            (func (export \"evaluate\") (param i32 i32) (result i32) (i32.const 0))
            (func (export \"on_response\") (param i32 i32) (result i32) (i32.const {code})))"
    );
    let plugin = onetdns_policy::WasmPolicy::from_wasm(&wat::parse_str(hook).unwrap()).unwrap();
    let rules = onetdns_policy::RuleEngine::default();
    let engine = onetdns_policy::PolicyEngine::new(rules, vec![plugin]);
    server.policy.store(Arc::new(engine));
}

fn answered_net() -> onetdns_core::NetIndex {
    onetdns_core::NetIndex::new(&["7.7.7.0/24".parse().unwrap()])
}

#[test]
fn every_answer_kept_from_a_client_is_logged_with_what_kept_it() {
    type Setup = fn(&NativeServer);
    let oversized = [0u8; MAX_LARGE_QUERY_BYTES + 1];
    let cases: [(&str, RecordType, Setup, [&str; 3]); 12] = [
        (
            "large.test.",
            RecordType::A,
            |server| update_features(server, |features| features.harden_large_queries = true),
            ["denied", "DROPPED", "harden_large_queries"],
        ),
        (
            "sixth.test.",
            RecordType::AAAA,
            |server| update_features(server, |features| features.block_aaaa = true),
            ["blocked", "NOERROR", "block_aaaa"],
        ),
        (
            "ruled.test.",
            RecordType::A,
            |server| decide(server, onetdns_policy::Action::Block),
            ["blocked", "NXDOMAIN", "policy"],
        ),
        (
            "refused.test.",
            RecordType::A,
            |server| decide(server, onetdns_policy::Action::Refuse),
            ["refused", "REFUSED", "policy"],
        ),
        (
            "listed.test.",
            RecordType::A,
            |_| {},
            ["blocked", "NXDOMAIN", "listed.test"],
        ),
        (
            "private.test.",
            RecordType::A,
            |server| update_features(server, |features| features.rebind_protection = true),
            ["blocked", "NXDOMAIN", "rebind_protection"],
        ),
        (
            "bogus.test.",
            RecordType::A,
            |server| update_features(server, |features| features.bogus_nxdomain = answered_net()),
            ["blocked", "NXDOMAIN", "bogus_nxdomain"],
        ),
        (
            "unwanted.test.",
            RecordType::A,
            |server| {
                update_features(server, |features| {
                    features.recurse_deny_answers = answered_net();
                });
            },
            ["blocked", "NXDOMAIN", "recurse_deny_answers"],
        ),
        (
            "alias.test.",
            RecordType::A,
            |_| {},
            ["blocked", "NXDOMAIN", "hidden.test"],
        ),
        (
            "judged.test.",
            RecordType::A,
            |server| decide_on_answer(server, 2),
            ["blocked", "NXDOMAIN", "response-policy"],
        ),
        (
            "denied.test.",
            RecordType::A,
            |server| decide_on_answer(server, 3),
            ["refused", "REFUSED", "response-policy"],
        ),
        (
            "answered.test.",
            RecordType::A,
            |_| {},
            ["resolved", "NOERROR", ""],
        ),
    ];
    let upstream = withholding_upstream();
    for (name, qtype, setup, expected) in cases {
        let (recorder, stats) = querylog_recorder();
        let rules = "||hidden.test^\n||listed.test^\n";
        let server = server_over(rules, forwarding_to(upstream)).with_recorder(Some(recorder));
        setup(&server);
        let mut request = q(name);
        request.question.as_mut().unwrap().qtype = qtype;
        let raw = (name == "large.test.").then_some(&oversized[..]);
        let answer = server.handle(&request, &RequestCtx { raw, ..ctx() });

        let event = wait_for_event(&stats, name);
        let logged = [event.action, event.rcode.as_str(), event.rule.as_str()];
        assert_eq!(logged, expected, "{name}");
        let rcode = answer.map(|answer| rcode_str(ResponseCode(answer.header.rcode)));
        assert_eq!(rcode.as_deref().unwrap_or("DROPPED"), event.rcode, "{name}");
    }
}
