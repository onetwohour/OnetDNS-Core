//! The reactor lane: which queries it takes, and answers and records that match the sync path.

use super::*;

#[test]
fn reactor_lane_defers_dropped_clients_to_sync_path() {
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(
            vec!["127.0.0.1:5399".parse().unwrap()],
            std::time::Duration::from_millis(50),
        )
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "",
            "",
            BlockResponse::NxDomain,
        ))),
        Arc::new(IpAcl::allow_all().with_drop(vec!["127.0.0.1/32".parse().unwrap()])),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);
    let packet = Message::query(0x7, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut out, Instant::now()),
        onetdns_runtime::ReactorDisposition::Fallback,
        "버린 클라이언트의 질의를 리액터가 맡았습니다"
    );
}

#[test]
/// The lane keeps on one thread only exchanges it can drive: recursion, and forwarding straight to
/// upstreams in plain DNS, over TLS or over QUIC. Split resolution picks its resolver by name,
/// which the lane does not.
fn the_lane_takes_a_resolver_only_where_it_can_drive_it() {
    use onetdns_config::BackendKind;
    use onetdns_forward::Upstream;

    let local = |port| std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let plain = Arc::new(Forwarder::new(vec![local(5399)], Duration::from_secs(1)));
    let quic = Arc::new(Forwarder::with_upstreams(
        vec![
            Upstream::doq(local(853), "dns.test"),
            Upstream::doh3(local(443), "dns.test", "/dns-query"),
        ],
        Duration::from_secs(1),
    ));
    let over_tcp = Arc::new(Forwarder::with_upstreams(
        vec![
            Upstream::udp(local(5399)),
            Upstream::dot(local(853), "dns.test"),
            Upstream::doh(local(443), "dns.test", "/dns-query"),
        ],
        Duration::from_secs(1),
    ));
    let dnscrypt = Arc::new(Forwarder::with_upstreams(
        vec![
            Upstream::udp(local(5399)),
            Upstream::dnscrypt(local(5443), "2.dnscrypt-cert.dns.test", [0; 32], None),
        ],
        Duration::from_secs(1),
    ));
    let recursor = Arc::new(onetdns_recurse::Recursor::new(
        vec![local(5399)],
        Duration::from_secs(1),
    ));
    let of = |backend, forwarder: &Arc<Forwarder>| {
        LaneResolver::of(backend, Some(recursor.clone()), Some(forwarder.clone()))
    };
    assert!(matches!(
        of(BackendKind::Forward, &plain),
        Some(LaneResolver::Forward(forwarder)) if Arc::ptr_eq(&forwarder, &plain)
    ));
    assert!(matches!(
        of(BackendKind::Forward, &quic),
        Some(LaneResolver::Forward(forwarder)) if Arc::ptr_eq(&forwarder, &quic)
    ));
    assert!(matches!(
        of(BackendKind::Forward, &over_tcp),
        Some(LaneResolver::Forward(forwarder)) if Arc::ptr_eq(&forwarder, &over_tcp)
    ));
    assert!(
        of(BackendKind::Forward, &dnscrypt).is_none(),
        "DNSCrypt 업스트림이 섞인 포워더는 레인이 몰 수 없다"
    );
    assert!(matches!(
        of(BackendKind::Recurse, &dnscrypt),
        Some(LaneResolver::Recurse(_))
    ));
    assert!(of(BackendKind::Split, &plain).is_none());
}

#[test]
/// Otherwise answers would go out as if the feature did not exist. Which settings close the gate is
/// checked by the config key table tests.
fn reactor_lane_defers_closed_gate_and_ns_rpz_to_sync_path() {
    use onetdns_runtime::ReactorDisposition;

    let lane_server = |engine: onetdns_filter::BlockEngine| {
        let (backend, cache) = lane_backend_and_cache();
        let recursor = Arc::new(
            onetdns_recurse::Recursor::new(
                vec!["127.0.0.1:5399".parse().unwrap()],
                std::time::Duration::from_millis(50),
            )
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
        );
        NativeServer::new(
            shared_filter(SnapshotCell::from_pointee(engine)),
            Arc::new(IpAcl::allow_all()),
            vec![],
            backend,
            60,
        )
        .with_reactor_lane(recursor, cache)
    };
    let plain = || onetdns_filter::build_from_str("", "", BlockResponse::NxDomain);
    let packet = Message::query(0x7, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let submit = |server: &NativeServer| {
        let mut out = onetdns_proto::Writer::with_limit(1232);
        server.reactor_submit(&packet, &ctx(), &mut out, std::time::Instant::now())
    };

    assert_eq!(
        submit(&lane_server(plain())),
        ReactorDisposition::Submitted,
        "필터가 없으면 레인에 제출된다"
    );

    let closed = lane_server(plain());
    update_features(&closed, |features| features.lanes.reactor = false);
    assert_eq!(submit(&closed), ReactorDisposition::Fallback);

    let mut parts = onetdns_filter::EngineParts::default();
    parts.rpz_nsdname.push(
        onetdns_filter::RpzNameRule::new(
            "evil-ns.example",
            true,
            FilterVerdict::Block(BlockResponse::NxDomain),
            0,
        )
        .unwrap(),
    );
    assert_eq!(
        submit(&lane_server(onetdns_filter::BlockEngine::new(
            parts,
            BlockResponse::NxDomain
        ))),
        ReactorDisposition::Fallback
    );
}

#[test]
fn chain_only_names_skip_the_reactor_lane_and_other_names_keep_it() {
    use onetdns_runtime::ReactorDisposition;

    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(
            vec!["127.0.0.1:5399".parse().unwrap()],
            std::time::Duration::from_millis(50),
        )
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);
    update_features(&server, |features| {
        features.lease_names = Some(lan_lease_scope());
        features.ipset_names = Some(video_names());
    });

    let submit = |name: &str, qtype: ApRt| {
        let packet = Message::query(7, ApName::from_str(name).unwrap(), qtype)
            .try_encode()
            .unwrap();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        server.reactor_submit(&packet, &ctx(), &mut out, std::time::Instant::now())
    };
    assert_eq!(
        submit("Printer.lan", ApRt::AAAA),
        ReactorDisposition::Fallback
    );
    assert_eq!(
        submit("9.1.168.192.in-addr.arpa", ApRt::PTR),
        ReactorDisposition::Fallback
    );
    assert_eq!(
        submit("cdn.video.example", ApRt::A),
        ReactorDisposition::Fallback
    );
    assert_eq!(
        submit("ordinary.example", ApRt::A),
        ReactorDisposition::Submitted
    );
}

#[test]
fn ddr_only_preempts_its_owner_in_the_reactor_lane() {
    use onetdns_runtime::ReactorDisposition;

    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(
            vec!["127.0.0.1:5399".parse().unwrap()],
            std::time::Duration::from_millis(50),
        )
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);
    update_features(&server, |features| features.ddr_enabled = true);

    let submit = |name: &str| {
        let packet = Message::query(7, ApName::from_str(name).unwrap(), ApRt::A)
            .try_encode()
            .unwrap();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        server.reactor_submit(&packet, &ctx(), &mut out, std::time::Instant::now())
    };
    assert_eq!(submit("_DNS.Resolver.ARPA"), ReactorDisposition::Fallback);
    assert_eq!(submit("ordinary.example"), ReactorDisposition::Submitted);
}

#[test]
/// The normal path reads every option but padding or strips it before keying the cache, so the lane
/// leaves those queries to it whether cookies are on or off.
fn the_reactor_lane_leaves_a_query_with_an_option_but_padding_to_the_normal_path() {
    use onetdns_runtime::ReactorDisposition;

    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(
            vec!["127.0.0.1:5399".parse().unwrap()],
            std::time::Duration::from_millis(50),
        )
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);
    let with_option = |name: &str, code: u16, data: Vec<u8>| {
        let mut query = q(name);
        let mut edns = Edns::default();
        edns.options.push((code, data));
        query.additionals.push(edns.try_to_record().unwrap());
        query
    };
    let submit = |request: &Message| {
        let packet = request.try_encode().unwrap();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        server.reactor_submit(&packet, &ctx(), &mut out, Instant::now())
    };
    for keeper in [None, Some(Arc::new(CookieKeeper::from_secret(&[3; 16])))] {
        let cookies = keeper.is_some();
        update_features(&server, |features| {
            features.cookies = CookiePolicy {
                keeper: keeper.clone(),
                strict: false,
            };
        });
        for (code, data) in [
            (OPT_COOKIE, vec![1; 8]),
            (OPT_NSID, vec![]),
            (onetdns_proto::EDNS_CLIENT_MAC, vec![0xaa; 6]),
        ] {
            assert_eq!(
                submit(&with_option("option-reactor.example", code, data)),
                ReactorDisposition::Fallback,
                "옵션 {code} 이 붙은 질의는 그 옵션을 읽는 일반 경로가 맡아야 합니다(쿠키 {cookies})"
            );
        }
        for (name, query) in [
            (
                "padded",
                with_option(
                    &format!("padded-{cookies}.example"),
                    onetdns_proto::EDNS_PADDING,
                    vec![0; 8],
                ),
            ),
            ("plain", q(&format!("plain-{cookies}.example"))),
        ] {
            assert_eq!(
                submit(&query),
                ReactorDisposition::Submitted,
                "{name} 질의는 레인이 맡아야 합니다(쿠키 {cookies})"
            );
        }
    }
}

#[test]
fn reactor_submit_charges_rate_limit_once_across_fallback() {
    use onetdns_runtime::ReactorDisposition;

    let packet = Message::query(0x31, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let build = |engine: onetdns_filter::BlockEngine, limiter: Arc<CountingLimiter>| {
        let (backend, cache) = lane_backend_and_cache();
        let recursor = Arc::new(
            onetdns_recurse::Recursor::new(
                vec!["127.0.0.1:5399".parse().unwrap()],
                std::time::Duration::from_millis(50),
            )
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()])
            .with_ignore_cd(false),
        );
        NativeServer::new(
            shared_filter(SnapshotCell::from_pointee(engine)),
            Arc::new(IpAcl::allow_all()),
            vec![limiter],
            backend,
            60,
        )
        .with_reactor_lane(recursor, cache)
    };

    let mut parts = onetdns_filter::EngineParts::default();
    parts.rpz_nsdname.push(
        onetdns_filter::RpzNameRule::new(
            "evil-ns.example",
            true,
            FilterVerdict::Block(BlockResponse::NxDomain),
            0,
        )
        .unwrap(),
    );
    let falling = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let server = build(
        onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain),
        falling.clone(),
    );
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut out, std::time::Instant::now()),
        ReactorDisposition::Fallback
    );
    assert_eq!(
        falling.0.load(Ordering::Relaxed),
        0,
        "동기 경로로 넘기는 질의는 레인에서 토큰을 소비하지 않아야 한다"
    );

    let taking = Arc::new(CountingLimiter(AtomicUsize::new(0)));
    let plain = build(
        onetdns_filter::build_from_str("", "", BlockResponse::NxDomain),
        taking.clone(),
    );
    let mut out2 = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        plain.reactor_submit(&packet, &ctx(), &mut out2, std::time::Instant::now()),
        ReactorDisposition::Submitted
    );
    assert_eq!(
        taking.0.load(Ordering::Relaxed),
        1,
        "떠맡을 때는 한 번 소비한다"
    );

    // A recursor that honors CD leaves CD queries to the synchronous path, so the reactor turns
    // them away after the lane has charged.
    let mut unchecked = Message::query(0x32, ApName::from_str("cd.example").unwrap(), ApRt::A);
    unchecked.header.checking_disabled = true;
    let mut out3 = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        plain.reactor_submit(
            &unchecked.try_encode().unwrap(),
            &ctx(),
            &mut out3,
            std::time::Instant::now()
        ),
        ReactorDisposition::Fallback
    );
    assert_eq!(
        taking.0.load(Ordering::Relaxed),
        1,
        "리액터가 거절한 질의의 토큰은 돌려줘야 한다"
    );
}

fn parity_server(authority: std::net::SocketAddr, parity: Parity, with_lane: bool) -> NativeServer {
    parity_server_with(authority, parity, with_lane, None)
}

fn lane_answer(server: &NativeServer, request: &Message) -> Message {
    use onetdns_runtime::ReactorDisposition;
    let packet = request.try_encode().expect("질의 인코딩");
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
        ReactorDisposition::Submitted,
        "레인이 받아야 대조가 의미 있다. Fallback이면 게이트가 막은 것"
    );
    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while out.is_empty() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);

        if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
            server.reactor_pump(&fds, 0, &map, std::time::Instant::now(), &mut out);
        }
        server.reactor_tick(std::time::Instant::now(), &mut out);
    }
    assert_eq!(out.len(), 1, "레인 응답이 정확히 하나 나와야 한다");
    Message::parse(&out[0].1).expect("레인 응답 파싱")
}

#[test]
/// Otherwise answers would depend on which path took the query.
fn reactor_lane_answers_match_the_sync_path() {
    let authority = spawn_parity_authority();
    let names = [
        "ok.",
        "nodata.",
        "nx.",
        "alias.",
        "alias2.",
        "extra.",
        "forgedad.",
        "dead.",
        "mixedttl.",
    ];
    for (parity, name) in [Parity::Recurse, Parity::Forward]
        .into_iter()
        .flat_map(|parity| names.map(|name| (parity, name)))
    {
        let mut request = Message::query(0x33, ApName::from_str(name).unwrap(), ApRt::A);

        request
            .additionals
            .push(onetdns_proto::Edns::default().try_to_record().unwrap());
        let sync = parity_server(authority, parity, false)
            .handle(&request, &ctx())
            .unwrap_or_else(|| panic!("{parity:?} {name}: 동기 응답이 없다"));
        let lane = lane_answer(&parity_server(authority, parity, true), &request);
        if parity == Parity::Recurse && name == "alias2." {
            assert_eq!(lane.answers.len(), 3, "2홉 추적의 답 누적이 어긋났다");
        }
        let name = format!("{parity:?} {name}");

        assert_eq!(lane.header.rcode, sync.header.rcode, "{name}: rcode 불일치");
        assert_eq!(
            (
                lane.header.authentic_data,
                lane.header.authoritative,
                lane.header.truncated,
                lane.header.recursion_available,
            ),
            (
                sync.header.authentic_data,
                sync.header.authoritative,
                sync.header.truncated,
                sync.header.recursion_available,
            ),
            "{name}: 헤더 비트 불일치(AD/AA/TC/RA)"
        );
        assert_eq!(
            record_keys(&lane.answers),
            record_keys(&sync.answers),
            "{name}: 답변 구획 불일치"
        );
        let ttls = |m: &Message| m.answers.iter().map(|r| r.ttl).collect::<Vec<_>>();
        assert_eq!(ttls(&lane), ttls(&sync), "{name}: 답변 TTL 불일치");
        assert_eq!(
            record_keys(&lane.authorities),
            record_keys(&sync.authorities),
            "{name}: 권한 구획 불일치"
        );
        assert_eq!(
            record_keys(&lane.additionals),
            record_keys(&sync.additionals),
            "{name}: 부가 구획 불일치"
        );

        let ede_of = |m: &Message| {
            m.opt()
                .and_then(onetdns_proto::Edns::from_record)
                .and_then(|e| e.ede())
                .map(|(code, _)| code)
        };
        assert_eq!(ede_of(&lane), ede_of(&sync), "{name}: EDE 불일치");
    }
}

fn drain_recent(stats: &onetdns_control::Stats) -> Vec<onetdns_control::QueryEvent> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let recent = stats.recent(8);
        if !recent.is_empty() || std::time::Instant::now() >= deadline {
            return recent;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn reactor_lane_records_query_events_like_the_sync_path() {
    let authority = spawn_parity_authority();

    for (parity, qname) in [Parity::Recurse, Parity::Forward]
        .into_iter()
        .flat_map(|parity| ["ok.", "alias.", "dead."].map(|qname| (parity, qname)))
    {
        let request = Message::query(0x44, ApName::from_str(qname).unwrap(), ApRt::A);

        let (sync_server, sync_stats) = parity_server_recording(authority, parity, false);
        let mut w = onetdns_proto::Writer::new();
        let responded = sync_server.respond(
            &request,
            &ctx(),
            &mut onetdns_runtime::Datagram::new(&request, &mut w),
        );
        assert!(responded, "동기 응답");
        let sync_events = drain_recent(&sync_stats);

        let (lane_server, lane_stats) = parity_server_recording(authority, parity, true);
        lane_answer(&lane_server, &request);
        let lane_events = drain_recent(&lane_stats);

        assert_eq!(sync_events.len(), 1, "동기: 질의당 이벤트 하나");
        assert_eq!(
            lane_events.len(),
            1,
            "레인: 질의당 이벤트 하나여야 한다(0이면 대시보드가 비고, 2면 이중 계상)"
        );
        let (s, l) = (&sync_events[0], &lane_events[0]);
        assert_eq!(
            (
                l.action,
                l.name.as_ref().map(ApName::to_string),
                l.qtype.as_str(),
                l.rcode.as_str()
            ),
            (
                s.action,
                s.name.as_ref().map(ApName::to_string),
                s.qtype.as_str(),
                s.rcode.as_str()
            ),
            "{parity:?} {qname}: 레인 이벤트가 동기 경로와 다르다"
        );
        assert_eq!(l.answers, s.answers, "답변 요약 불일치");
        assert_eq!(
            l.upstream, s.upstream,
            "{parity:?} {qname}: 응답 출처 불일치"
        );
        if parity == Parity::Forward && qname == "ok." {
            assert_eq!(
                s.upstream,
                authority.to_string(),
                "최종 답은 답한 업스트림을 출처로 남겨야 대조가 의미 있다"
            );
        }
        assert!(
            s.response_size > 0,
            "동기 경로가 보낸 응답 크기를 남기지 않았다"
        );
        assert_eq!(l.response_size, s.response_size, "응답 크기 불일치");
        assert_eq!(
            (l.reason.as_str(), l.stage.as_str(), l.detail.as_str()),
            (s.reason.as_str(), s.stage.as_str(), s.detail.as_str()),
            "진단(사유·단계·상세) 불일치"
        );
        assert!(
            l.latency_us > 0,
            "레인 처리시간이 0이다. 떠맡은 시각이 아니라 완료 시각으로 쟀다"
        );

        assert!(
            sync_stats.metrics.snapshot().avg_latency_ms() > Some(0.0),
            "동기 기준선이 지연을 안 남겼다면 대조가 공허하다"
        );
        assert!(
            lane_stats.metrics.snapshot().avg_latency_ms() > Some(0.0),
            "레인이 지연 지표를 남기지 않았다"
        );

        assert_eq!(
            lane_stats.metrics.snapshot().cache_lookups,
            sync_stats.metrics.snapshot().cache_lookups,
            "캐시 조회 계상 불일치"
        );
        assert_eq!(
            lane_stats.metrics.snapshot().cache_hits,
            sync_stats.metrics.snapshot().cache_hits,
            "캐시 적중 계상 불일치"
        );
    }
}

fn lane_backend_and_cache() -> (Arc<dyn Resolver>, crate::cache::CacheHandle) {
    let layer = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 64, 1, 0, 86_400, 0, 86_400);
    let handle = layer.handle();
    (Arc::new(layer), handle)
}

fn spawn_truncating_authority() -> std::net::SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = base_response(&req);
            resp.header.authoritative = true;
            resp.header.truncated = true;
            resp.questions = vec![q.clone()];
            resp.answers.push(ApRecord::new(
                q.name.clone(),
                60,
                ApRData::A(Ipv4Addr::new(192, 0, 2, 7)),
            ));
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    addr
}

fn spawn_mixed_truncating_authority() -> std::net::SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = base_response(&req);
            resp.header.authoritative = true;
            resp.header.truncated = q.name.to_ascii_lower().starts_with("tc");
            resp.questions = vec![q.clone()];
            resp.answers.push(ApRecord::new(
                q.name.clone(),
                60,
                ApRData::A(Ipv4Addr::new(192, 0, 2, 7)),
            ));
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    addr
}

struct SlowAnswer(std::time::Duration);

impl Resolver for SlowAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        std::thread::sleep(self.0);
        let mut response = base_response(request);
        let name = request.questions.first()?.name.clone();
        response.answers.push(ApRecord::new(
            name,
            60,
            ApRData::A(Ipv4Addr::new(9, 9, 9, 9)),
        ));
        Some(response)
    }
}

#[test]
#[ignore = "꼬리 지연 프로브: cargo test -p onetdns --release -- --ignored --nocapture"]
/// One retried query must not delay those behind it.
fn probe_lane_retry_fallback_head_of_line_delay() {
    use onetdns_runtime::ReactorDisposition;

    const FALLBACK: std::time::Duration = std::time::Duration::from_millis(400);
    let authority = spawn_mixed_truncating_authority();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(800))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let layer =
        crate::cache::CacheLayer::new(Arc::new(SlowAnswer(FALLBACK)), 64, 1, 0, 86_400, 0, 0);
    let cache = layer.handle();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    )
    .with_reactor_lane(recursor, cache);

    let names = ["tc0.", "ok1.", "ok2.", "ok3.", "ok4."];
    let start = std::time::Instant::now();
    for name in names {
        let packet = Message::query(0x60, ApName::from_str(name).unwrap(), ApRt::A)
            .try_encode()
            .unwrap();
        let mut w = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
            ReactorDisposition::Submitted,
            "{name}: 레인이 받아야 프로브가 성립한다"
        );
    }

    let mut done: Vec<(std::time::Duration, usize)> = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while done.len() < names.len() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);
        let mut out = Vec::new();
        if !fds.is_empty() {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 50) };
        }
        let now = std::time::Instant::now();
        server.reactor_pump(&fds, 0, &map, now, &mut out);
        server.reactor_tick(now, &mut out);
        for (_, wire) in &out {
            let parsed = Message::parse(wire).expect("응답 파싱");
            let is_fallback = parsed
                .answers
                .iter()
                .any(|record| matches!(record.rdata, ApRData::A(ip) if ip.octets()[0] == 9));
            done.push((start.elapsed(), usize::from(is_fallback)));
        }
    }

    assert_eq!(done.len(), names.len(), "전원 완료해야 한다");
    let lane_max = done
        .iter()
        .filter(|(_, fallback)| *fallback == 0)
        .map(|(at, _)| *at)
        .max()
        .expect("레인 응답이 있어야 한다");
    println!(
        "PROBE 동기 폴백 {:?} 동안 레인 질의 최대 지연 {:?} (완료 {}건)",
        FALLBACK,
        lane_max,
        done.len()
    );
    println!(
        "PROBE 인질 여부: 레인 최대 지연이 폴백 시간의 {:.0}%",
        lane_max.as_secs_f64() / FALLBACK.as_secs_f64() * 100.0
    );
}

#[test]
/// Otherwise only that query would fail.
fn reactor_lane_retry_is_resolved_by_the_sync_chain_not_servfail() {
    use onetdns_runtime::ReactorDisposition;

    let authority = spawn_truncating_authority();
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(500))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);

    let packet = Message::query(0x21, ApName::from_str("tcexample.").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
        ReactorDisposition::Submitted
    );

    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while out.is_empty() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);

        if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
            server.reactor_pump(&fds, 0, &map, std::time::Instant::now(), &mut out);
        }
        server.reactor_tick(std::time::Instant::now(), &mut out);
    }

    assert_eq!(out.len(), 1, "레인이 응답을 냈다");
    let resp = Message::parse(&out[0].1).expect("응답 파싱");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NoError.0,
        "동기 체인이 풀어야 한다. SERVFAIL이면 레인이 절단 응답을 실패로 종결한 것"
    );
    assert!(
        resp.answers.iter().any(
            |record| matches!(record.rdata, ApRData::A(ip) if ip == Ipv4Addr::new(1, 2, 3, 4))
        ),
        "동기 체인의 답이 나와야 한다: {:?}",
        resp.answers
    );
}

#[test]
/// A retry waits for the fallback thread however many wait before it. Their clients count against
/// the lane's share, and a query resolved on the receive loop holds up every other query of the
/// socket.
fn a_retry_waits_for_the_fallback_thread_however_many_queue() {
    use crate::native::lane::{LaneState, LANE};
    use onetdns_runtime::ReactorDisposition;

    /// Holds the fallback thread until opened, and counts the queries resolved on the receive loop.
    struct Gate {
        receive_loop: std::thread::ThreadId,
        inline: AtomicUsize,
        open: std::sync::Mutex<bool>,
        opened: std::sync::Condvar,
    }
    impl Resolver for Gate {
        fn resolve(&self, request: &Message) -> Option<Message> {
            if std::thread::current().id() == self.receive_loop {
                self.inline.fetch_add(1, Ordering::Relaxed);
            } else {
                let open = self.open.lock().unwrap();
                drop(self.opened.wait_while(open, |open| !*open).unwrap());
            }
            FixedAnswer.resolve(request)
        }
    }

    let gate = Arc::new(Gate {
        receive_loop: std::thread::current().id(),
        inline: AtomicUsize::new(0),
        open: std::sync::Mutex::new(false),
        opened: std::sync::Condvar::new(),
    });
    let layer = crate::cache::CacheLayer::new(gate.clone(), 64, 1, 0, 86_400, 0, 86_400);
    let cache = layer.handle();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(
            vec![spawn_truncating_authority()],
            Duration::from_millis(500),
        )
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(BlockEngine::empty(
            BlockResponse::NxDomain,
        ))),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    )
    .with_reactor_lane(recursor, cache);
    let drive = |out: &mut Vec<(SocketAddr, Vec<u8>)>| {
        let (mut fds, mut map) = (Vec::new(), Vec::new());
        server.reactor_collect(&mut fds, &mut map);
        // SAFETY: `fds` outlives the call and holds the number of entries passed.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
        let now = Instant::now();
        server.reactor_pump(&fds, 0, &map, now, out);
        server.reactor_tick(now, out);
    };

    let retries: u16 = 512;
    let mut out = Vec::new();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    for id in 0..retries {
        let name = ApName::from_str(&format!("tcqueue{id}.")).unwrap();
        let packet = Message::query(id, name, ApRt::A).try_encode().unwrap();
        assert_eq!(
            server.reactor_submit(&packet, &ctx(), &mut w, Instant::now()),
            ReactorDisposition::Submitted
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while LANE.with(|slot| slot.borrow().as_ref().map_or(0, LaneState::live)) > 0 {
            assert!(
                Instant::now() < deadline,
                "레인이 질의 {id}를 넘기지 않았다"
            );
            drive(&mut out);
        }
    }
    let waiting = LANE.with(|slot| slot.borrow().as_ref().map_or(0, |st| st.clients.len()));
    let inline = gate.inline.load(Ordering::Relaxed);
    *gate.open.lock().unwrap() = true;
    gate.opened.notify_all();
    let deadline = Instant::now() + Duration::from_secs(10);
    while out.len() < usize::from(retries) && Instant::now() < deadline {
        drive(&mut out);
    }
    assert_eq!(
        inline, 0,
        "fallback 스레드가 살아 있는데 수신 루프가 질의를 직접 풀었다"
    );
    assert_eq!(
        waiting,
        usize::from(retries),
        "넘긴 질의가 모두 fallback 스레드를 기다려야 한다"
    );
    assert_eq!(
        out.len(),
        usize::from(retries),
        "넘긴 질의마다 답이 나가야 한다"
    );
}

#[test]
/// The fallback thread rings the lane's bell, so a loop that waits without a deadline still wakes
/// for its answer; and a lane with nothing left gives the loop nothing to wait for, or a shutdown
/// would wait out its whole drain budget.
fn a_fallback_answer_wakes_a_poll_without_a_deadline() {
    use onetdns_runtime::ReactorDisposition;

    let authority = spawn_truncating_authority();
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(500))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);

    let packet = Message::query(0x22, ApName::from_str("tcwake.").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, Instant::now()),
        ReactorDisposition::Submitted
    );

    let mut out = Vec::new();
    while out.is_empty() {
        let (mut fds, mut map) = (Vec::new(), Vec::new());
        server.reactor_collect(&mut fds, &mut map);
        assert!(
            !fds.is_empty(),
            "답을 기다리는 레인은 기다릴 소켓을 내야 한다"
        );
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 10_000) };
        assert!(
            ready > 0,
            "답이 poll을 깨워야 한다. 0이면 시한까지 잠들었다"
        );
        let now = Instant::now();
        server.reactor_pump(&fds, 0, &map, now, &mut out);
        server.reactor_tick(now, &mut out);
    }
    assert_eq!(out.len(), 1, "질의 하나에 응답 하나");

    let (mut fds, mut map) = (Vec::new(), Vec::new());
    server.reactor_collect(&mut fds, &mut map);
    assert!(fds.is_empty(), "할 일이 없는 레인이 소켓을 냈다");
}

#[test]
/// A lane replaced between collecting and pumping leaves entries for slots the new lane does not
/// have.
fn a_lane_does_not_pump_entries_another_lane_collected() {
    use crate::native::lane::LaneState;

    let silent: std::net::SocketAddr = "127.0.0.1:5399".parse().unwrap();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![silent], std::time::Duration::from_millis(50))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let forwarder = Arc::new(Forwarder::new(
        vec![silent],
        std::time::Duration::from_millis(50),
    ));
    for resolver in [
        LaneResolver::Recurse(recursor),
        LaneResolver::Forward(forwarder),
    ] {
        let (backend, cache) = lane_backend_and_cache();
        let runtime = Arc::new(LaneRuntime {
            factory: None,
            cache,
            resolver: Some(resolver),
        });
        let now = Instant::now();
        let mut first = LaneState::new(backend.clone(), runtime.clone()).expect("레인 엔진");
        let request = Message::query(1, ApName::from_str("replaced.example.").unwrap(), ApRt::A);
        assert!(first.submit(&request, 0, now), "레인이 질의를 받아야 한다");
        let (mut fds, mut map) = (Vec::new(), Vec::new());
        first.collect_pollfds(&mut fds, &mut map);
        assert!(
            fds.len() > 1,
            "먼저 있던 레인의 슬롯이 poll 집합에 들어가야 한다"
        );
        for fd in &mut fds {
            fd.revents = libc::POLLIN;
        }

        let mut second = LaneState::new(backend, runtime).expect("레인 엔진");
        second.pump(&fds, 0, &map, now);
        assert!(
            second.done.is_empty(),
            "다른 레인이 모은 항목으로 완료를 냈다"
        );
    }
}

#[test]
/// Folding the fallback result into None would make a permanent failure look like a transport
/// failure, and the client would get a false network error reason.
fn reactor_lane_fallback_failure_keeps_its_reason() {
    use onetdns_runtime::ReactorDisposition;

    struct PermanentFailure;
    impl Resolver for PermanentFailure {
        fn resolve(&self, _req: &Message) -> Option<Message> {
            None
        }
        fn resolve_outcome(&self, _req: &Message) -> ResolveOutcome {
            ResolveOutcome::Failure(ResolveFailure::Permanent(Some(
                onetdns_proto::ede_code::NO_REACHABLE_AUTHORITY,
            )))
        }
    }

    let authority = spawn_truncating_authority();
    let layer =
        crate::cache::CacheLayer::new(Arc::new(PermanentFailure), 64, 1, 0, 86_400, 0, 86_400);
    let cache = layer.handle();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(500))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    )
    .with_reactor_lane(recursor, cache);

    let mut request = Message::query(0x22, ApName::from_str("tcfail.").unwrap(), ApRt::A);
    request
        .additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let packet = request.try_encode().unwrap();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
        ReactorDisposition::Submitted
    );

    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while out.is_empty() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);

        if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
            server.reactor_pump(&fds, 0, &map, std::time::Instant::now(), &mut out);
        }
        server.reactor_tick(std::time::Instant::now(), &mut out);
    }

    assert_eq!(out.len(), 1, "레인이 응답을 냈다");
    let resp = Message::parse(&out[0].1).expect("응답 파싱");
    assert_eq!(resp.header.rcode, ResponseCode::ServFail.0);
    let ede = resp
        .opt()
        .and_then(onetdns_proto::Edns::from_record)
        .and_then(|edns| edns.ede())
        .map(|(code, _)| code);
    assert_eq!(
        ede,
        Some(onetdns_proto::ede_code::NO_REACHABLE_AUTHORITY),
        "동기 체인이 알린 사유가 나가야 한다. 23이면 실패를 전송 실패로 뭉갠 것"
    );
}

#[test]
/// The lane builds the answer under the config at submit and stores it separately afterward;
/// storing into a cache cleared in between would bring back an answer from the old config.
fn reactor_lane_answer_does_not_land_in_a_cache_cleared_after_submit() {
    use onetdns_runtime::ReactorDisposition;

    let authority = spawn_mixed_truncating_authority();
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(500))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache.clone());

    let resolve = |name: &str, clear_after_submit: bool| {
        let request = Message::query(0x31, ApName::from_str(name).unwrap(), ApRt::A);
        let packet = request.try_encode().unwrap();
        let mut w = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
            ReactorDisposition::Submitted,
            "{name}: 레인이 받아야 확인할 수 있습니다"
        );
        if clear_after_submit {
            cache.clear();
        }
        assert_eq!(
            pump_lane_until_answered(&server).len(),
            1,
            "{name}: 레인이 답해야 합니다"
        );
        request
    };

    let kept = resolve("okkept.", false);
    assert!(
        cache.lane_response(&kept).is_some(),
        "비우지 않았으면 레인의 답이 담겨야 합니다"
    );
    let dropped = resolve("okdropped.", true);
    assert!(
        cache.lane_response(&dropped).is_none(),
        "맡긴 뒤에 비운 캐시에 레인의 답이 담겼습니다"
    );
}

/// Empty after 5 seconds without one.
fn pump_lane_until_answered(server: &NativeServer) -> Vec<(std::net::SocketAddr, Vec<u8>)> {
    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while out.is_empty() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);
        if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
            server.reactor_pump(&fds, 0, &map, std::time::Instant::now(), &mut out);
        }
        server.reactor_tick(std::time::Instant::now(), &mut out);
    }
    out
}

#[test]
/// The lane picks the answer with the feature set and filter at submit; tagging it with those at
/// completion would serve an answer chosen under old conditions as a cache hit under the new config.
fn reactor_lane_answer_carries_the_generation_it_was_submitted_under() {
    use onetdns_runtime::{ReactorDisposition, WireDisposition};

    let authority = spawn_mixed_truncating_authority();
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(500))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        cache.clone(),
    )))
    .with_reactor_lane(recursor, cache);

    let resolve = |name: &str, reload_after_submit: fn(&NativeServer)| {
        let packet = Message::query(0x32, ApName::from_str(name).unwrap(), ApRt::A)
            .try_encode()
            .unwrap();
        let mut w = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.reactor_submit(&packet, &ctx(), &mut w, Instant::now()),
            ReactorDisposition::Submitted,
            "{name}: 레인이 받아야 확인할 수 있습니다"
        );
        reload_after_submit(&server);
        assert_eq!(
            pump_lane_until_answered(&server).len(),
            1,
            "{name}: 레인이 답해야 합니다"
        );
        let mut hit = onetdns_proto::Writer::with_limit(1232);
        server.handle_udp_wire_hit(&packet, &ctx(), &mut hit, onetdns_runtime::Now::read())
    };

    assert_eq!(
        resolve("okfresh.", |_| {}),
        WireDisposition::Respond,
        "같은 세대 안에서 끝난 레인의 답은 wire 항목으로 나가야 합니다"
    );
    assert_eq!(
        resolve("okstale.", |server| update_features(server, |features| {
            features.wire_epoch += 1
        })),
        WireDisposition::Fallback,
        "맡긴 뒤 세대가 바뀌었는데 레인의 답이 새 세대의 wire 항목으로 나갔습니다"
    );
    assert_eq!(
        resolve("okrefiltered.", |server| server.filter.store(Arc::new(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain)
        ))),
        WireDisposition::Fallback,
        "맡긴 뒤 필터가 바뀌었는데 레인의 답이 새 필터의 wire 항목으로 나갔습니다"
    );
}

fn spawn_cloaking_authority() -> std::net::SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("mock bind");
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let tracker = ApName::from_str("tracker.evil.example").unwrap();
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.questions.first().cloned() else {
                continue;
            };
            let mut resp = base_response(&req);
            resp.header.authoritative = true;
            resp.questions = vec![q.clone()];
            if q.name.eq_ignore_case(&tracker) {
                resp.answers.push(ApRecord::new(
                    q.name.clone(),
                    60,
                    ApRData::A(Ipv4Addr::new(203, 0, 113, 9)),
                ));
            } else {
                resp.answers.push(ApRecord::new(
                    q.name.clone(),
                    60,
                    ApRData::Cname(tracker.clone()),
                ));
            }
            let _ = sock.send_to(&resp.try_encode().unwrap(), from);
        }
    });
    addr
}

#[test]
fn reactor_lane_applies_cname_uncloaking_to_resolved_answers() {
    use onetdns_runtime::ReactorDisposition;

    let authority = spawn_cloaking_authority();
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(800))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "||tracker.evil.example^",
            "",
            BlockResponse::NxDomain,
        ))),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache);
    update_features(&server, |features| features.recursion_offered = true);

    let mut query = Message::query(
        0x11,
        ApName::from_str("cdn.publisher.example").unwrap(),
        ApRt::A,
    );
    query
        .additionals
        .push(onetdns_proto::Edns::default().try_to_record().unwrap());
    let packet = query.try_encode().unwrap();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
        ReactorDisposition::Submitted,
        "질의 이름 자체는 Allow라 레인에 제출된다"
    );

    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while out.is_empty() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);

        if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
            server.reactor_pump(&fds, 0, &map, std::time::Instant::now(), &mut out);
        }
        server.reactor_tick(std::time::Instant::now(), &mut out);
    }

    assert_eq!(out.len(), 1, "레인이 응답을 냈다");
    let resp = Message::parse(&out[0].1).expect("응답 파싱");
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NXDomain.0,
        "클로킹 CNAME 대상이 차단이면 답이 아니라 차단 응답이 나가야 한다"
    );
    assert!(
        resp.opt().is_some() && resp.header.recursion_available,
        "차단 응답이 다른 응답처럼 OPT와 RA를 갖추지 않았습니다"
    );
}

#[test]
/// The lane accepts by the query name alone, so the hidden name shows only in the answer. No
/// response alone cannot be told from one still in progress, so completion is checked through the
/// log.
fn reactor_lane_answers_nothing_when_a_cname_target_has_noresponse() {
    use onetdns_runtime::ReactorDisposition;

    let authority = spawn_cloaking_authority();
    let (backend, cache) = lane_backend_and_cache();
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![authority], std::time::Duration::from_millis(800))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let (recorder, stats) = querylog_recorder();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
            "||tracker.evil.example^$dnsrewrite=NORESPONSE",
            "",
            BlockResponse::NxDomain,
        ))),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_reactor_lane(recursor, cache)
    .with_recorder(Some(recorder));

    let packet = Message::query(
        0x12,
        ApName::from_str("cdn.publisher.example").unwrap(),
        ApRt::A,
    )
    .try_encode()
    .unwrap();
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(&packet, &ctx(), &mut w, std::time::Instant::now()),
        ReactorDisposition::Submitted,
        "대조군이 무효입니다: 질의 이름 자체는 허용이라 레인에 제출돼야 합니다"
    );

    let dropped = || {
        stats
            .recent(8)
            .iter()
            .any(|event| event.action == "blocked" && event.rcode == "DROPPED")
    };
    let mut out = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while out.is_empty() && !dropped() && std::time::Instant::now() < deadline {
        let mut fds = Vec::new();
        let mut map = Vec::new();
        server.reactor_collect(&mut fds, &mut map);

        if fds.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        } else {
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 100) };
            server.reactor_pump(&fds, 0, &map, std::time::Instant::now(), &mut out);
        }
        server.reactor_tick(std::time::Instant::now(), &mut out);
    }

    assert!(
        out.is_empty(),
        "별칭 뒤에 숨은 무응답 이름에 레인이 답했습니다"
    );
    assert!(dropped(), "레인이 무응답 처리를 마치지 않았습니다");
}

#[test]
/// The fallback thread's cache hit reaches the query log, which the receive loop writes.
fn a_retried_query_the_chain_answers_from_its_cache_is_logged_as_a_hit() {
    struct CachedAnswer;
    impl Resolver for CachedAnswer {
        fn resolve(&self, request: &Message) -> Option<Message> {
            onetdns_forward::note_cache_hit();
            FixedAnswer.resolve(request)
        }
    }
    let recursor = Arc::new(
        onetdns_recurse::Recursor::new(vec![spawn_truncating_authority()], Duration::from_secs(1))
            .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]),
    );
    let (recorder, stats) = querylog_recorder();
    let filter = onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain);
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(filter)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(CachedAnswer),
        60,
    )
    .with_reactor_lane(recursor, lane_backend_and_cache().1)
    .with_recorder(Some(recorder));
    let packet = Message::query(0x22, ApName::from_str("tccached.").unwrap(), ApRt::A);
    let mut w = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.reactor_submit(
            &packet.try_encode().unwrap(),
            &ctx(),
            &mut w,
            Instant::now()
        ),
        onetdns_runtime::ReactorDisposition::Submitted
    );
    assert_eq!(pump_lane_until_answered(&server).len(), 1);
    let events = drain_recent(&stats);
    assert_eq!(events.len(), 1);
    assert_ne!(
        events[0].flags & onetdns_control::flag::CACHE_HIT,
        0,
        "보조 스레드의 캐시 적중을 기록에서 빠뜨렸습니다"
    );
}
