//! The wire lane and the response cache, whose answers must match the normal path.

use super::*;

#[test]
/// Both bits mean nothing in a query. Left in, they would split the cache key, so such queries
/// would always go upstream, and an answer the upstream gave because of the bits could land under
/// the normal key.
fn ra_and_rcode_query_bits_share_the_normal_cache() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Counting(Arc<AtomicUsize>);
    impl Resolver for Counting {
        fn resolve(&self, request: &Message) -> Option<Message> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let mut response = base_response(request);
            let name = request.questions.first().unwrap().name.clone();
            response.answers.push(ApRecord::new(
                name,
                300,
                ApRData::A(Ipv4Addr::new(1, 2, 3, 4)),
            ));
            Some(response)
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let backend: Arc<dyn Resolver> = Arc::new(crate::cache::CacheLayer::new(
        Arc::new(Counting(calls.clone())),
        64,
        1,
        0,
        86_400,
        0,
        86_400,
    ));
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_features(recursive());

    let plain = Message::query(
        0x1001,
        ApName::from_str("ra.example").unwrap(),
        RecordType::A,
    );
    server.handle(&plain, &ctx()).expect("정상 질의 응답");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "대조군: 첫 질의가 백엔드를 한 번 부릅니다"
    );

    let mut ra = Message::query(
        0x1002,
        ApName::from_str("ra.example").unwrap(),
        RecordType::A,
    );
    ra.header.recursion_available = true;
    let response = server.handle(&ra, &ctx()).expect("RA 질의 응답");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "RA 비트가 선 질의도 정상 질의가 담은 캐시를 써서 백엔드를 다시 부르지 않아야 합니다"
    );
    assert_eq!(response.answers.len(), 1, "캐시에서 답을 돌려받아야 합니다");
    assert!(
        response.header.recursion_available,
        "응답의 RA 는 서버가 세웁니다"
    );

    let mut other = Message::query(
        0x1003,
        ApName::from_str("other.example").unwrap(),
        RecordType::A,
    );
    other.header.recursion_available = true;
    server.handle(&other, &ctx()).expect("다른 이름 응답");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "대조군: 캐시에 없는 이름은 RA 질의라도 백엔드를 부릅니다"
    );
}

#[test]
fn wire_lane_hits_patch_id_and_respect_filter_generation() {
    use onetdns_runtime::WireDisposition;

    let engine = onetdns_filter::build_from_str("||blocked.example^", "", BlockResponse::NxDomain);
    let (backend, cache) = fixed_answer_cache();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        cache,
    )));

    let first_wire = Message::query(0x0101, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&first_wire, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );
    let first = Message::parse(&out.buf).expect("미스 경로 응답");
    assert_eq!(first.header.id, 0x0101);
    assert_eq!(first.answers.len(), 1);

    let second_wire = Message::query(0x0202, ApName::from_str("OK.EXAMPLE").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut out2 = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(
            &second_wire,
            &ctx(),
            &mut out2,
            onetdns_runtime::Now::read()
        ),
        WireDisposition::Respond
    );
    let second = Message::parse(&out2.buf).expect("히트 경로 응답");
    assert_eq!(second.header.id, 0x0202);
    assert_eq!(second.answers[0].rdata, first.answers[0].rdata);
    assert_eq!(
        second.questions[0].name.to_ascii_lower(),
        "ok.example",
        "질의 이름은 요청 케이스 구간으로 패치"
    );

    let blocked_wire = Message::query(
        0x0303,
        ApName::from_str("blocked.example").unwrap(),
        ApRt::A,
    )
    .try_encode()
    .unwrap();
    let mut out3 = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(
            &blocked_wire,
            &ctx(),
            &mut out3,
            onetdns_runtime::Now::read()
        ),
        WireDisposition::Respond,
        "차단 응답은 빠른 경로가 직접 만듭니다"
    );
    let blocked = Message::parse(&out3.buf).unwrap();
    assert_eq!(blocked.header.id, 0x0303);
    assert_eq!(blocked.header.rcode, ResponseCode::NXDomain.0);

    server.filter.store(Arc::new(onetdns_filter::build_from_str(
        "||other.example^",
        "",
        BlockResponse::NxDomain,
    )));
    let third_wire = Message::query(0x0404, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut out4 = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&third_wire, &ctx(), &mut out4, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );
    assert_eq!(Message::parse(&out4.buf).unwrap().header.id, 0x0404);

    update_features(&server, |features| features.lanes.wire = false);
    server.features.take_test_loads();
    let mut out5 = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&third_wire, &ctx(), &mut out5, onetdns_runtime::Now::read()),
        WireDisposition::Fallback,
        "경로 조건이 닫히면 담아 둔 답이 있어도 내보내지 않습니다"
    );
    assert_eq!(
        server.features.take_test_loads(),
        0,
        "닫힌 wire 경로는 기능 세트를 읽지 않고 넘겨야 합니다"
    );
}

#[test]
fn wire_answers_are_timed_from_the_datagram_arrival() {
    use onetdns_runtime::WireDisposition;

    let cases = [
        (BlockEngine::empty(BlockResponse::NxDomain), "ok.example"),
        (
            onetdns_filter::build_from_str("||blocked.example^", "", BlockResponse::NxDomain),
            "blocked.example",
        ),
    ];
    for (engine, name) in cases {
        let (recorder, stats) = onetdns_control::channel(
            64,
            64,
            3600,
            onetdns_control::RecorderOpts {
                querylog: true,
                anonymize: None,
                ignored: vec![],
                stats_retention_secs: 3600,
            },
            onetdns_control::PersistOpts::default(),
        );
        let (backend, cache) = fixed_answer_cache();
        let server = NativeServer::new(
            shared_filter(SnapshotCell::from_pointee(engine)),
            Arc::new(IpAcl::allow_all()),
            vec![],
            backend,
            60,
        )
        .with_wire_fast_path(Some((
            crate::cache::wire::WireEntryFactory::new(0, 86_400),
            cache,
        )))
        .with_recorder(Some(recorder));
        let wire = Message::query(0x0303, ApName::from_str(name).unwrap(), ApRt::A)
            .try_encode()
            .unwrap();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.handle_wire(&wire, &ctx(), &mut out, onetdns_runtime::Now::read()),
            WireDisposition::Respond
        );

        std::thread::sleep(Duration::from_millis(5));
        let arrived = onetdns_runtime::Now::read();
        std::thread::sleep(Duration::from_millis(20));
        out.clear();
        assert_eq!(
            server.handle_wire(&wire, &ctx(), &mut out, arrived),
            WireDisposition::Respond
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        let latest = loop {
            let recent = stats.recent(8);
            if recent.len() >= 2 || Instant::now() >= deadline {
                break recent.first().cloned().expect("기록이 없습니다");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(
            latest.latency_us >= 20_000,
            "{name}: 처리 시간을 받은 시각이 아니라 답을 찾은 뒤부터 쟀습니다: {} us",
            latest.latency_us
        );
    }
}

#[test]
fn wire_lane_long_key_falls_back_to_structured_response() {
    use onetdns_runtime::WireDisposition;

    let server = shaped_server(true);
    let name = ApName::from_str(&"a".repeat(55)).expect("정상 55바이트 라벨");
    let request = Message::query(0x5151, name.clone(), ApRt::A);
    let packet = request.try_encode().expect("정상 DNS 질의");
    let mut output = onetdns_proto::Writer::with_limit(1232);

    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        WireDisposition::Fallback,
        "긴 키는 할당 없는 wire 레인 대신 구조화 경로가 맡습니다"
    );
    let response = server.handle(&request, &ctx()).expect("구조화 응답");
    assert_eq!(response.header.id, 0x5151);
    assert!(response
        .answers
        .iter()
        .any(|record| record.name.eq_ignore_case(&name) && record.rtype == ApRt::A));
}

#[test]
fn an_answer_blocked_behind_a_cname_is_not_stored_for_the_wire_path() {
    use onetdns_runtime::WireDisposition;

    for response in [
        BlockResponse::NxDomain,
        BlockResponse::ZeroIp,
        BlockResponse::Refused,
        BlockResponse::NoData,
    ] {
        let layer =
            crate::cache::CacheLayer::new(Arc::new(ShapedAnswer), 64, 1, 0, 86_400, 0, 86_400);
        let cache = layer.handle();
        let server = NativeServer::new(
            shared_filter(SnapshotCell::from_pointee(onetdns_filter::build_from_str(
                "||target.example^",
                "",
                response,
            ))),
            Arc::new(IpAcl::allow_all()),
            vec![],
            Arc::new(layer),
            60,
        )
        .with_wire_fast_path(Some((
            crate::cache::wire::WireEntryFactory::new(0, 86_400),
            cache.clone(),
        )));
        let packet = Message::query(0x61, ApName::from_str("alias.example").unwrap(), ApRt::A)
            .try_encode()
            .unwrap();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.handle_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
            WireDisposition::Respond
        );
        let answer = Message::parse(&out.buf).unwrap();
        assert!(
            !answer
                .answers
                .iter()
                .any(|record| record.rdata == ApRData::A(Ipv4Addr::new(192, 0, 2, 20))),
            "{response:?}: CNAME 뒤의 이름이 막혀야 합니다"
        );

        let tag = server
            .features
            .load()
            .wire_tag(server.filter.load().as_arc());
        let scanned = crate::cache::wire::scan_query(&packet).unwrap();
        assert!(
            cache
                .wire_get(scanned.key(), tag, onetdns_core::Uptime::now())
                .is_none(),
            "{response:?}: CNAME 뒤에서 막힌 답이 빠른 경로 캐시에 담겼습니다"
        );
    }
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_split_local_outside_cache_vs_cached_wire_hit() {
    fn local_server(mode: u8) -> NativeServer {
        let ttl = Arc::new(AtomicU32::new(300));
        let addresses = Arc::new(
            crate::resolver::layers::LocalAddressTable::new(
                &[("router.lan".to_string(), Ipv4Addr::new(192, 168, 0, 1))],
                &[],
                ttl,
            )
            .unwrap(),
        );
        let empty_filter = || {
            shared_filter(SnapshotCell::from_pointee(
                onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
            ))
        };

        if mode < 2 {
            let cache =
                crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 64, 1, 0, 86_400, 0, 86_400);
            let handle = cache.handle();
            let wire_cache = (mode == 1).then(|| handle.clone());
            let local = crate::resolver::layers::LocalAddressLayer::new(
                Arc::new(cache),
                addresses,
                wire_cache,
            );
            NativeServer::new(
                empty_filter(),
                Arc::new(IpAcl::allow_all()),
                vec![],
                Arc::new(local),
                60,
            )
            .with_wire_fast_path(Some((
                crate::cache::wire::WireEntryFactory::new(0, 86_400),
                handle,
            )))
        } else {
            let local = crate::resolver::layers::LocalAddressLayer::new(
                Arc::new(FixedAnswer),
                addresses,
                None,
            );
            let cache = crate::cache::CacheLayer::new(Arc::new(local), 64, 1, 0, 86_400, 0, 86_400);
            let handle = cache.handle();
            NativeServer::new(
                empty_filter(),
                Arc::new(IpAcl::allow_all()),
                vec![],
                Arc::new(cache),
                60,
            )
            .with_wire_fast_path(Some((
                crate::cache::wire::WireEntryFactory::new(0, 86_400),
                handle,
            )))
        }
    }

    const ITERS: u32 = 1_000_000;
    let packet = Message::query(
        0x1234,
        ApName::from_str("router.lan").unwrap(),
        RecordType::A,
    )
    .try_encode()
    .unwrap();
    for (label, server) in [
        ("outside-cache", local_server(0)),
        ("fixed-local-wire", local_server(1)),
        ("cached-wire", local_server(2)),
    ] {
        let mut output = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
            onetdns_runtime::WireDisposition::Respond
        );
        let started = Instant::now();
        for _ in 0..ITERS {
            assert_eq!(
                server.handle_wire(
                    std::hint::black_box(&packet),
                    &ctx(),
                    &mut output,
                    onetdns_runtime::Now::read(),
                ),
                onetdns_runtime::WireDisposition::Respond
            );
            std::hint::black_box(&output.buf);
        }
        println!(
            "{label}: {:.2} ns/query",
            started.elapsed().as_nanos() as f64 / f64::from(ITERS)
        );
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn split_local_fixed_wire_rejects_late_old_ttl_generation() {
    let ttl = Arc::new(AtomicU32::new(17));
    let addresses = Arc::new(
        crate::resolver::layers::LocalAddressTable::new(
            &[("router.lan".to_string(), Ipv4Addr::new(192, 168, 0, 1))],
            &[],
            ttl.clone(),
        )
        .unwrap(),
    );
    let cache = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 64, 1, 0, 86_400, 0, 86_400);
    let handle = cache.handle();
    let local = crate::resolver::layers::LocalAddressLayer::new(
        Arc::new(cache),
        addresses,
        Some(handle.clone()),
    );
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(local),
        60,
    )
    .with_ttl_sources(Arc::new(AtomicU32::new(60)), ttl.clone())
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        handle.clone(),
    )));

    let request = Message::query(
        0x1234,
        ApName::from_str("router.lan").unwrap(),
        RecordType::A,
    );
    let packet = request.try_encode().unwrap();
    let now = onetdns_runtime::Now::read();
    let later = |secs| onetdns_runtime::Now {
        instant: now.instant + Duration::from_secs(secs),
        uptime: now.uptime + Duration::from_secs(secs),
    };
    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, now),
        onetdns_runtime::WireDisposition::Respond
    );
    assert_eq!(Message::parse(&output.buf).unwrap().answers[0].ttl, 17);
    let old_wire = handle.wire_entry_for(&request).expect("고정 로컬 wire");

    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, later(3_600),),
        onetdns_runtime::WireDisposition::Respond
    );
    assert_eq!(
        Message::parse(&output.buf).unwrap().answers[0].ttl,
        17,
        "로컬 설정 TTL은 캐시 나이만큼 감소하지 않음"
    );

    ttl.store(0, Ordering::Release);
    update_features(&server, |features| features.wire_epoch += 1);
    assert!(handle.install_local_wire_for_test(&request, old_wire.clone()));
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, later(7_200),),
        onetdns_runtime::WireDisposition::Respond
    );
    assert_eq!(
        Message::parse(&output.buf).unwrap().answers[0].ttl,
        0,
        "늦게 삽입된 이전 세대 wire가 TTL 0 핫 변경을 가리면 안 됨"
    );
    let zero_wire = handle.wire_entry_for(&request).expect("TTL 0 고정 wire");
    assert!(!crate::cache::wire::WireEntry::ptr_eq(
        &old_wire, &zero_wire
    ));

    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, later(86_400),),
        onetdns_runtime::WireDisposition::Respond
    );
    assert_eq!(Message::parse(&output.buf).unwrap().answers[0].ttl, 0);
    let zero_hit = handle.wire_entry_for(&request).expect("TTL 0 wire hit");
    assert!(crate::cache::wire::WireEntry::ptr_eq(&zero_wire, &zero_hit));

    ttl.store(u32::MAX, Ordering::Release);
    update_features(&server, |features| features.wire_epoch += 1);
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, later(172_800),),
        onetdns_runtime::WireDisposition::Respond
    );
    assert_eq!(
        Message::parse(&output.buf).unwrap().answers[0].ttl,
        u32::MAX
    );

    let txt = Message::query(
        0x2345,
        ApName::from_str("router.lan").unwrap(),
        RecordType::TXT,
    );
    let txt_packet = txt.try_encode().unwrap();
    assert_eq!(
        server.handle_wire(&txt_packet, &ctx(), &mut output, later(172_801),),
        onetdns_runtime::WireDisposition::Respond
    );
    assert!(Message::parse(&output.buf).unwrap().answers.is_empty());
    assert!(
        handle.wire_entry_for(&txt).is_some(),
        "빈 로컬 NODATA도 업스트림으로 떨어뜨리지 않고 wire 재사용"
    );
}

#[test]
/// Mistaking it would stop its TTLs from aging.
fn outer_override_is_not_mislabeled_as_local_wire() {
    let ttl = Arc::new(AtomicU32::new(17));
    let addresses = Arc::new(
        crate::resolver::layers::LocalAddressTable::new(
            &[("router.lan".to_string(), Ipv4Addr::new(192, 168, 0, 1))],
            &[],
            ttl,
        )
        .unwrap(),
    );
    let cache = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 64, 1, 0, 86_400, 0, 86_400);
    let handle = cache.handle();
    let local = crate::resolver::layers::LocalAddressLayer::new(
        Arc::new(cache),
        addresses,
        Some(handle.clone()),
    );
    let stub = crate::resolver::layers::StubLayer::new(
        Arc::new(local),
        vec![(
            "router.lan".to_string(),
            Arc::new(FixedAnswer) as Arc<dyn Resolver>,
        )],
    )
    .unwrap();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(stub),
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        handle.clone(),
    )));

    let request = Message::query(
        0x3456,
        ApName::from_str("router.lan").unwrap(),
        RecordType::A,
    );
    let packet = request.try_encode().unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        onetdns_runtime::WireDisposition::Respond
    );
    let response = Message::parse(&output.buf).unwrap();
    assert_eq!(response.answers[0].ttl, 300, "바깥 Stub 응답이 우선");
    assert!(
        handle.wire_entry_for(&request).is_none(),
        "실제 로컬 합성 계층을 지나지 않은 응답은 고정 TTL로 저장하지 않음"
    );
}

#[test]
/// Otherwise answers would depend on whether the cache hit.
fn wire_fast_path_answers_match_the_normal_path() {
    use onetdns_runtime::WireDisposition;

    let mut compared = 0usize;
    for name in [
        "ok.example",
        "multi.example",
        "alias.example",
        "nodata.example",
    ] {
        let wire_server = shaped_server(true);
        let plain_server = shaped_server(false);
        let request = Message::query(0x51, ApName::from_str(name).unwrap(), ApRt::A);
        let packet = request.try_encode().unwrap();

        let mut warm = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            wire_server.handle_wire(&packet, &ctx(), &mut warm, onetdns_runtime::Now::read()),
            WireDisposition::Respond,
            "{name}: 미스도 응답해야 한다"
        );
        plain_server
            .handle(&request, &ctx())
            .expect("일반 경로 미스");

        let mut hit = onetdns_proto::Writer::with_limit(1232);
        let disposition =
            wire_server.handle_wire(&packet, &ctx(), &mut hit, onetdns_runtime::Now::read());
        let plain = plain_server
            .handle(&request, &ctx())
            .expect("일반 경로 히트");
        if disposition != WireDisposition::Respond {
            continue;
        }
        let fast = Message::parse(&hit.buf).expect("wire 히트 응답");
        compared += 1;

        assert_eq!(
            fast.header.rcode, plain.header.rcode,
            "{name}: rcode 불일치"
        );
        assert_eq!(fast.header.id, request.header.id, "{name}: 요청 ID 에코");
        assert_eq!(
            (
                fast.header.authentic_data,
                fast.header.authoritative,
                fast.header.truncated,
                fast.header.recursion_available,
            ),
            (
                plain.header.authentic_data,
                plain.header.authoritative,
                plain.header.truncated,
                plain.header.recursion_available,
            ),
            "{name}: 헤더 비트 불일치"
        );
        assert_eq!(
            record_keys(&fast.answers),
            record_keys(&plain.answers),
            "{name}: 답변 구획 불일치"
        );
        assert_eq!(
            record_keys(&fast.authorities),
            record_keys(&plain.authorities),
            "{name}: 권한 구획 불일치"
        );
        assert_eq!(
            record_keys(&fast.additionals),
            record_keys(&plain.additionals),
            "{name}: 부가 구획 불일치"
        );
    }

    assert_eq!(compared, 4, "wire 고속 경로로 실제 대조한 형태 수");
}

#[test]
fn wire_lane_trivial_filter_serves_hit_via_fast_path() {
    use onetdns_runtime::WireDisposition;

    let engine = onetdns_filter::build_from_str("", "", BlockResponse::NxDomain);
    assert!(engine.is_trivially_allow(), "빈 필터는 자명-허용");
    let (backend, cache) = fixed_answer_cache();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        cache,
    )));

    let miss = Message::query(0x0111, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&miss, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );
    let first = Message::parse(&out.buf).expect("미스 응답");
    assert_eq!(first.answers.len(), 1);

    let hit = Message::query(0x0222, ApName::from_str("OK.EXAMPLE").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut out2 = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&hit, &ctx(), &mut out2, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );
    let second = Message::parse(&out2.buf).expect("히트 응답");
    assert_eq!(second.header.id, 0x0222);
    assert_eq!(second.answers[0].rdata, first.answers[0].rdata);
    assert_eq!(second.questions[0].name.to_ascii_lower(), "ok.example");
}

#[test]
/// Splitting it would store the same answer twice.
fn wire_fast_path_uses_the_response_cache_as_its_only_index() {
    use onetdns_runtime::WireDisposition;

    let engine = onetdns_filter::build_from_str("", "", BlockResponse::NxDomain);
    let cache_layer =
        crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 64, 1, 0, 86_400, 0, 86_400);
    let response_cache = cache_layer.handle();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(cache_layer),
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        response_cache.clone(),
    )));

    let request = Message::query(0x1111, ApName::from_str("shared.example").unwrap(), ApRt::A);
    let request_wire = request.try_encode().unwrap();
    let scanned = crate::cache::wire::scan_query(&request_wire).unwrap();
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(
            &request_wire,
            &ctx(),
            &mut out,
            onetdns_runtime::Now::read()
        ),
        WireDisposition::Respond
    );

    let filter = server.filter.load();
    let filter_tag = server.features.load().wire_tag(filter.as_arc());
    let wire_entry = response_cache
        .wire_get(scanned.key(), filter_tag, onetdns_core::Uptime::now())
        .expect("응답 캐시의 wire 항목")
        .entry()
        .clone();
    let response_entry = response_cache
        .wire_entry_for(&request)
        .expect("구조화 항목이 wire 표현으로 승격되어야 합니다");
    assert!(
        crate::cache::wire::WireEntry::ptr_eq(&wire_entry, &response_entry),
        "UDP fast path와 일반 응답 경로가 같은 단일 할당 payload를 사용해야 합니다"
    );

    let Some(ResolveOutcome::Response(parsed)) = response_cache.lane_answer(&request) else {
        panic!("UDP 이외 경로는 공유 wire를 필요할 때 파싱합니다");
    };
    assert_eq!(parsed.answers.len(), 1);
    assert_eq!(
        parsed.answers[0].rdata,
        Message::parse(&out.buf).unwrap().answers[0].rdata
    );
}

#[test]
fn wire_lane_hit_charges_rate_limit_once_across_fallback() {
    use onetdns_runtime::WireDisposition;

    let limiter = Arc::new(CountingLimiter(AtomicUsize::new(0)));

    let engine =
        onetdns_filter::build_from_str("", "", BlockResponse::NxDomain).with_clients(vec![
            onetdns_filter::ClientPolicy::with_options(
                vec!["10.0.0.0/8".parse().unwrap()],
                vec![],
                vec![],
                &[],
                &[],
                false,
                Some(true),
            ),
        ]);
    let (backend, cache) = fixed_answer_cache();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![limiter.clone()],
        backend,
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        cache,
    )));

    let miss = Message::query(0x1, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&miss, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );

    limiter.0.store(0, Ordering::Relaxed);

    let hit = Message::query(0x2, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut out2 = onetdns_proto::Writer::with_limit(1232);
    let ss_ctx = RequestCtx {
        src: "10.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };
    assert_eq!(
        server.handle_wire(&hit, &ss_ctx, &mut out2, onetdns_runtime::Now::read()),
        WireDisposition::Fallback
    );
    assert_eq!(
        limiter.0.load(Ordering::Relaxed),
        0,
        "폴백하는 히트는 wire 경로에서 rate limit 토큰을 소비하지 않아야 한다"
    );
}

/// What a client gets for `name` over UDP: from the wire path when it answers, else from the normal
/// path the transport hands the query to.
fn udp_answer(server: &NativeServer, name: &str, ctx: &RequestCtx) -> Message {
    use onetdns_runtime::WireDisposition;

    let query = Message::query(0x1, ApName::from_str(name).unwrap(), ApRt::A);
    let mut out = onetdns_proto::Writer::with_limit(1232);
    let wire = query.try_encode().unwrap();
    match server.handle_wire(&wire, ctx, &mut out, onetdns_runtime::Now::read()) {
        WireDisposition::Respond => Message::parse(&out.buf).unwrap(),
        _ => server.handle(&query, ctx).unwrap(),
    }
}

#[test]
fn a_wire_hit_applies_the_answer_address_rules_of_the_client_it_reaches() {
    let mut parts = onetdns_filter::EngineParts::default();
    onetdns_filter::parse_rpz_text(
        "32.4.3.2.1.rpz-ip CNAME .\n32.9.2.0.192.rpz-client-ip CNAME rpz-passthru.\n",
        &mut parts,
    );
    let engine = onetdns_filter::BlockEngine::new(parts, BlockResponse::NxDomain);
    let (backend, cache) = fixed_answer_cache();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        cache,
    )));
    let exempt = RequestCtx {
        src: "192.0.2.9:5555".parse().unwrap(),
        ..ctx()
    };

    for _ in 0..2 {
        assert_eq!(
            udp_answer(&server, "ok.example", &exempt).header.rcode,
            ResponseCode::NoError.0,
            "주소 트리거가 맞은 클라이언트는 답 주소 규칙에 막히지 않아야 합니다"
        );
    }
    assert_eq!(
        udp_answer(&server, "ok.example", &ctx()).header.rcode,
        ResponseCode::NXDomain.0,
        "다른 클라이언트에게 간 답을 wire 적중으로 받아도 답 주소 규칙이 막아야 합니다"
    );
}

#[test]
fn a_wire_hit_applies_the_alias_rules_of_the_client_it_reaches() {
    struct Cloaked;
    impl Resolver for Cloaked {
        fn resolve(&self, request: &Message) -> Option<Message> {
            let mut response = base_response(request);
            let name = request.questions.first().unwrap().name.clone();
            let tracker = ApName::from_str("tracker.example").unwrap();
            response
                .answers
                .push(ApRecord::new(name, 300, ApRData::Cname(tracker.clone())));
            response.answers.push(ApRecord::new(
                tracker,
                300,
                ApRData::A(Ipv4Addr::new(1, 2, 3, 4)),
            ));
            Some(response)
        }
    }

    let engine = onetdns_filter::build_from_str("||tracker.example^", "", BlockResponse::NxDomain)
        .with_clients(vec![onetdns_filter::ClientPolicy::with_options(
            vec!["192.0.2.9/32".parse().unwrap()],
            vec![],
            vec![],
            &[],
            &[],
            true,
            None,
        )]);
    let layer = crate::cache::CacheLayer::new(Arc::new(Cloaked), 64, 1, 0, 86_400, 0, 86_400);
    let cache = layer.handle();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(layer),
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        cache,
    )));
    let unfiltered = RequestCtx {
        src: "192.0.2.9:5555".parse().unwrap(),
        ..ctx()
    };

    for _ in 0..2 {
        assert_eq!(
            udp_answer(&server, "cloak.example", &unfiltered)
                .answers
                .len(),
            2,
            "필터를 끈 클라이언트는 CNAME 대상 규칙에 막히지 않아야 합니다"
        );
    }
    assert_eq!(
        udp_answer(&server, "cloak.example", &ctx()).header.rcode,
        ResponseCode::NXDomain.0,
        "다른 클라이언트에게 간 답을 wire 적중으로 받아도 CNAME 대상 규칙이 막아야 합니다"
    );
}

#[test]
/// TCP has no such limit, so it must answer there. This path has no truncation ladder: without
/// falling back, a datagram past the RFC 1035 size goes out, and the client sees no TC, so it never
/// retries over TCP.
fn the_allocation_free_path_declines_a_non_edns_udp_answer_over_512_bytes() {
    let mut zone_text = String::from(
        "$ORIGIN wide.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n",
    );
    for index in 1..=60 {
        zone_text.push_str(&format!("many IN A 198.51.100.{index}\n"));
    }
    let zones = onetdns_authority::ZoneStore::from_iter([onetdns_authority::parse_zone(
        &zone_text,
        "wide.test",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let authority = Arc::new(crate::resolver::layers::AuthorityLayer::new(
        Arc::new(FixedAnswer),
        store.clone(),
    ));
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        authority,
        60,
    )
    .with_authority_wire_path(Some(store));

    let request = Message::query(
        0x5150,
        ApName::from_str("many.wide.test").unwrap(),
        RecordType::A,
    );
    let packet = request.try_encode().unwrap();

    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        onetdns_runtime::WireDisposition::Fallback,
        "512바이트를 넘는 답을 EDNS 없는 UDP 로 그대로 내보냈습니다"
    );
    assert!(output.buf.is_empty(), "물러설 때 절반 쓴 응답을 남겼습니다");

    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let mut tcp_output = onetdns_proto::Writer::with_limit(65535);
    assert_eq!(
        server.handle_wire(&packet, &tcp, &mut tcp_output, onetdns_runtime::Now::read()),
        onetdns_runtime::WireDisposition::Respond,
        "TCP 에는 512바이트 상한이 없습니다"
    );
    assert!(tcp_output.buf.len() > 512);
}

#[test]
/// If the fast path kept answering, the hidden name would be answered until the stored answer
/// expires. Falling back or dropping are both fine, as long as nothing goes out.
fn wire_fast_path_stops_answering_a_cached_name_that_gets_noresponse() {
    use onetdns_runtime::WireDisposition;

    let server = shaped_server(true);
    let request = Message::query(0x0606, ApName::from_str("multi.example").unwrap(), ApRt::A);
    let wire = request.try_encode().unwrap();
    for attempt in ["담는 질의", "담아 둔 답을 쓰는 질의"] {
        let mut out = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.handle_wire(&wire, &ctx(), &mut out, onetdns_runtime::Now::read()),
            WireDisposition::Respond,
            "대조군이 무효입니다: {attempt}가 고속 경로로 답하지 않았습니다"
        );
    }

    server.filter.store(Arc::new(onetdns_filter::build_from_str(
        "||multi.example^$dnsrewrite=NORESPONSE",
        "",
        BlockResponse::NxDomain,
    )));
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_ne!(
        server.handle_wire(&wire, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "무응답 규칙을 건 이름에 고속 경로가 답했습니다"
    );
    assert!(
        server.handle(&request, &ctx()).is_none(),
        "무응답 규칙을 건 이름에 보통 경로가 답했습니다"
    );
}

#[test]
fn chain_only_names_skip_the_wire_lane_and_other_names_keep_it() {
    use onetdns_runtime::WireDisposition;

    let (backend, cache) = fixed_answer_cache();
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
        cache,
    )));
    let send = |name: &str, qtype: ApRt| {
        let packet = Message::query(9, ApName::from_str(name).unwrap(), qtype)
            .try_encode()
            .unwrap();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        server.handle_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read())
    };
    for _ in 0..2 {
        assert_eq!(send("printer.lan", ApRt::A), WireDisposition::Respond);
    }

    update_features(&server, |features| {
        features.lease_names = Some(lan_lease_scope())
    });
    assert_eq!(
        send("Printer.LAN", ApRt::A),
        WireDisposition::Fallback,
        "담아 둔 답이 있어도 임대 이름은 DHCP 계층이 답해야 합니다"
    );
    assert_eq!(
        send("9.1.168.192.in-addr.arpa", ApRt::PTR),
        WireDisposition::Fallback
    );
    assert_eq!(send("printer.lan", ApRt::HTTPS), WireDisposition::Respond);
    assert_eq!(send("ok.example", ApRt::A), WireDisposition::Respond);

    assert_eq!(send("cdn.video.example", ApRt::A), WireDisposition::Respond);
    update_features(&server, |features| {
        features.ipset_names = Some(video_names())
    });
    assert_eq!(
        send("cdn.Video.example", ApRt::A),
        WireDisposition::Fallback,
        "담아 둔 답이 있어도 ipset을 채울 이름은 체인을 거쳐야 합니다"
    );
    assert_eq!(send("ok.example", ApRt::A), WireDisposition::Respond);
}

#[test]
/// The fast path writes the block straight from the query bytes; the message, its EDNS, and the
/// query log entry must be what the normal path produces for the same query.
#[expect(clippy::too_many_lines)]
fn wire_lane_block_answers_match_the_normal_path() {
    use onetdns_runtime::WireDisposition;

    let blocks = [
        BlockResponse::NxDomain,
        BlockResponse::NoData,
        BlockResponse::Refused,
        BlockResponse::ZeroIp,
        BlockResponse::Custom {
            v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
            v6: None,
        },
        BlockResponse::Custom {
            v4: None,
            v6: Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        },
    ];
    for block in blocks {
        let (recorder, stats) = onetdns_control::channel(
            64,
            64,
            3600,
            onetdns_control::RecorderOpts {
                querylog: true,
                anonymize: None,
                ignored: vec![],
                stats_retention_secs: 3600,
            },
            onetdns_control::PersistOpts::default(),
        );
        let (backend, cache) = fixed_answer_cache();
        let engine = onetdns_filter::build_from_str("||blocked.example^", "", block);
        let server = NativeServer::new(
            shared_filter(SnapshotCell::from_pointee(engine)),
            Arc::new(IpAcl::allow_all()),
            vec![],
            backend,
            60,
        )
        .with_wire_fast_path(Some((
            crate::cache::wire::WireEntryFactory::new(0, 86_400),
            cache,
        )))
        .with_recorder(Some(recorder));
        let mut logged = 0;
        for qtype in [ApRt::A, ApRt::AAAA, ApRt::TXT] {
            for (edns, rd, name) in [
                (None, true, "blocked.example"),
                (Some(false), true, "Ads.Blocked.EXAMPLE"),
                (Some(true), false, "blocked.example"),
            ] {
                let mut query = Message::query(0x4242, ApName::from_str(name).unwrap(), qtype);
                query.header.recursion_desired = rd;
                query.header.checking_disabled = !rd;
                if let Some(dnssec_ok) = edns {
                    let opt = Edns {
                        dnssec_ok,
                        ..Edns::default()
                    };
                    query.additionals.push(opt.try_to_record().unwrap());
                }
                let wire = query.try_encode().unwrap();
                let case = format!(
                    "{block:?} {qtype:?} {name} edns={edns:?} rd={rd} cd={}",
                    !rd
                );

                let mut fast = onetdns_proto::Writer::with_limit(1232);
                assert_eq!(
                    server.handle_wire(&wire, &ctx(), &mut fast, onetdns_runtime::Now::read()),
                    WireDisposition::Respond,
                    "{case}"
                );
                let request = Message::parse(&wire).unwrap();
                let response = server.handle(&request, &ctx()).unwrap();
                let mut normal = onetdns_proto::Writer::with_limit(1232);
                onetdns_runtime::encode_limited(&request, &response, &mut normal);
                assert_eq!(
                    format!("{:?}", Message::parse(&fast.buf).unwrap()),
                    format!("{:?}", Message::parse(&normal.buf).unwrap()),
                    "{case}"
                );

                logged += 2;
                let deadline = Instant::now() + Duration::from_secs(3);
                let recent = loop {
                    if stats.recent(64).len() >= logged || Instant::now() >= deadline {
                        break stats.recent(2);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                };
                let entry = |event: &onetdns_control::QueryEvent| {
                    (
                        event.name.clone(),
                        event.qtype.clone(),
                        event.action,
                        event.rcode.clone(),
                        event.reason.clone(),
                        event.stage.clone(),
                        event.rule.clone(),
                        event.list.clone(),
                    )
                };
                assert_eq!(recent.len(), 2, "{case}");
                assert_eq!(entry(&recent[1]), entry(&recent[0]), "{case}");
            }
        }
    }
}

#[test]
/// A UDP reader answers through this what waits on no upstream, and leaves a miss unresolved for a
/// spare.
fn the_local_wire_path_answers_what_needs_no_upstream() {
    use onetdns_runtime::WireDisposition;

    let (backend, cache) = fixed_answer_cache();
    let engine = onetdns_filter::build_from_str("||blocked.example^", "", BlockResponse::NxDomain);
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(engine)),
        Arc::new(IpAcl::allow_all()),
        vec![],
        backend,
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        cache,
    )));
    let query = |name: &str| {
        Message::query(0x4242, ApName::from_str(name).unwrap(), ApRt::A)
            .try_encode()
            .unwrap()
    };
    let answer = |packet: &[u8], resolve: bool| {
        let mut out = onetdns_proto::Writer::with_limit(1232);
        let now = onetdns_runtime::Now::read();
        if resolve {
            server.handle_wire(packet, &ctx(), &mut out, now)
        } else {
            server.handle_wire_local(packet, &ctx(), &mut out, now)
        }
    };

    assert_eq!(
        answer(&query("blocked.example"), false),
        WireDisposition::Respond,
        "차단한 이름을 spare 에 넘겼습니다"
    );
    let miss = query("ok.example");
    for _ in 0..2 {
        assert_eq!(
            answer(&miss, false),
            WireDisposition::Fallback,
            "상위 서버를 기다릴 미스를 읽는 워커가 직접 풀었습니다"
        );
    }
    assert_eq!(answer(&miss, true), WireDisposition::Respond);
    assert_eq!(
        answer(&miss, false),
        WireDisposition::Respond,
        "캐시 적중을 spare 에 넘겼습니다"
    );
}

#[test]
/// A wire entry carries the tag of the engine that judged it, and a hit does not redo the CNAME
/// check. The allocator can build a later engine in a freed one's memory, so a tag taken from the
/// address would let entries the old engine judged hit under the new one.
fn an_engine_built_in_freed_memory_gets_its_own_wire_tag() {
    let features = NativeFeatures::default();
    let first = Arc::new(onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain));
    let first_tag = features.wire_tag(&first);
    let freed = Arc::as_ptr(&first);
    drop(first);
    let second = Arc::new(onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain));
    assert_ne!(
        features.wire_tag(&second),
        first_tag,
        "새 엔진이 이전 엔진의 태그를 받았습니다(같은 주소: {})",
        std::ptr::eq(Arc::as_ptr(&second), freed)
    );
}

/// Answers `ok.example` A from the wire cache once warmed, beside an unrelated authority zone when
/// `beside_zone` is set.
fn cached_wire_server(beside_zone: bool) -> NativeServer {
    let (backend, cache) = fixed_answer_cache();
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
        cache,
    )));
    if !beside_zone {
        return server;
    }
    let zone = onetdns_authority::parse_zone(
        "$ORIGIN fast.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n",
        "fast.test",
    )
    .unwrap();
    server.with_authority_wire_path(Some(Arc::new(SnapshotCell::new(Arc::new(
        onetdns_authority::ZoneStore::from_iter([zone]),
    )))))
}

fn ok_example_wire() -> Vec<u8> {
    Message::query(0x1234, ApName::from_str("ok.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap()
}

#[test]
/// The authority path declines a name outside its zones and the cache path takes it. The cache path
/// must reuse the scan and the feature set the authority path made, on a miss and on a hit.
fn a_query_beside_an_authority_zone_is_scanned_once() {
    let server = cached_wire_server(true);
    let packet = ok_example_wire();
    for round in ["미스", "적중"] {
        crate::cache::testing::SCANS.set(0);
        server.features.take_test_loads();
        let mut out = onetdns_proto::Writer::with_limit(1232);
        assert_eq!(
            server.handle_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
            onetdns_runtime::WireDisposition::Respond,
            "{round}"
        );
        assert_eq!(
            crate::cache::testing::SCANS.get(),
            1,
            "{round}: 두 경로가 패킷을 한 번만 스캔해야 합니다"
        );
        assert_eq!(
            server.features.take_test_loads(),
            1,
            "{round}: 두 경로가 기능 세트를 한 번만 읽어야 합니다"
        );
    }
}

#[test]
fn a_tcp_query_hits_what_a_udp_one_stored() {
    let server = cached_wire_server(false);
    let packet = ok_example_wire();
    let tcp = RequestCtx {
        transport: RtTransport::Do53Tcp,
        ..ctx()
    };
    let mut out = onetdns_proto::Writer::new();
    let mut local = |ctx| {
        out.clear();
        let answered =
            server.handle_wire_local(&packet, ctx, &mut out, onetdns_runtime::Now::read());
        (answered == onetdns_runtime::WireDisposition::Respond)
            .then(|| Message::parse(&out.buf).unwrap())
    };
    assert!(
        local(&tcp).is_none(),
        "대조군이 무효입니다. 이미 담겨 있습니다"
    );
    udp_answer(&server, "ok.example", &ctx());
    let hit = local(&tcp).expect("UDP 가 담은 답을 TCP 가 쓰지 못했습니다");
    let address = ApRData::A(Ipv4Addr::new(1, 2, 3, 4));
    assert_eq!((hit.header.id, &hit.answers[0].rdata), (0x1234, &address));
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_cached_wire_hit_beside_an_authority_zone() {
    const ITERS: u32 = 2_000_000;
    let packet = ok_example_wire();
    for round in 0..3 {
        for (label, beside_zone) in [("cached-wire", false), ("cached-wire-beside-zone", true)] {
            let server = cached_wire_server(beside_zone);
            let mut output = onetdns_proto::Writer::with_limit(1232);
            assert_eq!(
                server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
                onetdns_runtime::WireDisposition::Respond
            );
            let started = Instant::now();
            for _ in 0..ITERS {
                assert_eq!(
                    server.handle_wire(
                        std::hint::black_box(&packet),
                        &ctx(),
                        &mut output,
                        onetdns_runtime::Now::read(),
                    ),
                    onetdns_runtime::WireDisposition::Respond
                );
                std::hint::black_box(&output.buf);
            }
            println!(
                "round {round} {label}: {:.2} ns/query",
                started.elapsed().as_nanos() as f64 / f64::from(ITERS)
            );
        }
    }
}
