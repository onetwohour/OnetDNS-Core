//! Replacing features, lanes, and resolvers at run time: each query sees one generation.

use super::*;

#[test]
fn gated_swap_tracks_emptiness() {
    let printer = || {
        Views::new(vec![NativeView {
            nets: vec!["127.0.0.1/32".parse().unwrap()],
            local_a: vec![(
                ApName::from_str("printer.lan").unwrap().canonical_key(),
                Ipv4Addr::new(192, 168, 1, 5),
            )],
            ..NativeView::default()
        }])
    };
    let printer_for = |views: &Views| {
        let key = ApName::from_str("printer.lan").unwrap().canonical_key();
        let client = ClientInfo {
            source_ip: "127.0.0.1".parse().unwrap(),
            client_id: None,
            transport: onetdns_core::Transport::Do53Udp,
            authenticated: false,
        };
        views.a(&key, &client)
    };
    let views: GatedSwap<Views> = GatedSwap::from_pointee(Views::default());
    assert!(!views.present(), "빈 값은 present=false");
    assert!(
        views.load_present().is_none(),
        "비어 있으면 값을 읽지 않아야 합니다"
    );

    views.store(Arc::new(printer()));
    assert!(views.present(), "채워지면 present=true");
    assert_eq!(
        views.load_present().and_then(|views| printer_for(&views)),
        Some(Ipv4Addr::new(192, 168, 1, 5)),
        "채운 값을 읽어야 합니다"
    );

    views.store(Arc::new(Views::new(vec![NativeView {
        nets: vec!["0.0.0.0/0".parse().unwrap()],
        ..NativeView::default()
    }])));
    assert!(
        !views.present(),
        "이름이 없는 뷰는 아무것도 답하지 않으므로 present=false 여야 합니다"
    );

    let seeded = GatedSwap::from_pointee(printer());
    assert!(seeded.present(), "비어 있지 않게 생성하면 처음부터 true");

    let policy = GatedSwap::from_pointee(onetdns_policy::PolicyEngine::default());
    assert!(!policy.present(), "기본 정책 엔진은 비어 있다");
}

#[test]
#[ignore = "microbenchmark: run with --release -- --ignored --nocapture"]
fn bench_native_feature_snapshot_reuse() {
    use std::hint::black_box;

    const ITERS: u64 = 4_000_000;
    const ROUNDS: usize = 6;

    fn once(swap: &SnapshotCell<NativeFeatures>, iters: u64) -> f64 {
        let mut sink = 0usize;
        let started = Instant::now();
        for _ in 0..iters {
            let features = black_box(swap.load());
            sink ^= black_box(features.edns_buffer.0 as usize);
            sink ^= black_box(features.ddr_enabled as usize);
        }
        black_box(sink);
        started.elapsed().as_nanos() as f64 / iters as f64
    }

    fn twice(swap: &SnapshotCell<NativeFeatures>, iters: u64) -> f64 {
        let mut sink = 0usize;
        let started = Instant::now();
        for _ in 0..iters {
            let first = black_box(swap.load());
            sink ^= black_box(first.edns_buffer.0 as usize);
            let second = black_box(swap.load());
            sink ^= black_box(second.ddr_enabled as usize);
        }
        black_box(sink);
        started.elapsed().as_nanos() as f64 / iters as f64
    }

    let swap = SnapshotCell::from_pointee(NativeFeatures::default());
    black_box(once(&swap, 100_000));
    black_box(twice(&swap, 100_000));
    let mut one = Vec::with_capacity(ROUNDS);
    let mut two = Vec::with_capacity(ROUNDS);
    for round in 0..ROUNDS {
        if round % 2 == 0 {
            one.push(once(&swap, ITERS));
            two.push(twice(&swap, ITERS));
        } else {
            two.push(twice(&swap, ITERS));
            one.push(once(&swap, ITERS));
        }
    }
    let range = |values: &[f64]| {
        values
            .iter()
            .fold((f64::INFINITY, 0.0f64), |(low, high), value| {
                (low.min(*value), high.max(*value))
            })
    };
    let (one_low, one_high) = range(&one);
    let (two_low, two_high) = range(&two);
    let ratios: Vec<_> = two.iter().zip(&one).map(|(old, new)| old / new).collect();
    let (ratio_low, ratio_high) = range(&ratios);
    println!(
        "feature snapshot: twice={two_low:.2}..{two_high:.2} ns/query \
         once={one_low:.2}..{one_high:.2} ns/query ratio={ratio_low:.2}..{ratio_high:.2}x"
    );
}

#[test]
fn one_query_loads_the_feature_set_once() {
    use onetdns_runtime::WireDisposition;

    let zones = Arc::new(SnapshotCell::new(Arc::new(
        onetdns_authority::ZoneStore::new(),
    )));
    let wire = shaped_server(true).with_authority_wire_path(Some(zones));
    let request = Message::query(0x51, ApName::from_str("ok.example").unwrap(), ApRt::A);
    let packet = request.try_encode().unwrap();
    let mut out = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        wire.handle_udp_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );
    out.clear();
    wire.features.take_test_loads();
    assert_eq!(
        wire.handle_udp_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond,
        "두 번째 질의는 캐시에서 답해야 합니다"
    );
    assert_eq!(
        wire.features.take_test_loads(),
        1,
        "권한 경로와 캐시 경로가 기능 세트를 함께 써야 합니다"
    );

    update_features(&wire, |features| {
        features.lanes.wire = false;
        features.lanes.authority = false;
    });
    wire.features.take_test_loads();
    out.clear();
    assert_eq!(
        wire.handle_udp_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Fallback
    );
    assert_eq!(
        wire.features.take_test_loads(),
        0,
        "닫힌 경로는 기능 세트를 읽지 않고 넘겨야 합니다"
    );

    let plain = shaped_server(false);
    plain.features.take_test_loads();
    plain.handle(&request, &ctx()).expect("일반 경로 응답");
    assert_eq!(
        plain.features.take_test_loads(),
        1,
        "일반 경로가 질의 하나에 기능 세트를 한 번만 읽어야 합니다"
    );
}

#[test]
fn one_query_decides_access_once() {
    struct CountingAcl(AtomicUsize);
    impl onetdns_core::AccessControl for CountingAcl {
        fn check(&self, _: &onetdns_core::ClientInfo) -> onetdns_core::AclDecision {
            self.0.fetch_add(1, Ordering::Relaxed);
            onetdns_core::AclDecision::Allow
        }
        fn drops(&self, _: std::net::IpAddr) -> Option<onetdns_core::DropReason> {
            None
        }
    }

    let acl = Arc::new(CountingAcl(AtomicUsize::new(0)));
    let layer = crate::cache::CacheLayer::new(Arc::new(ShapedAnswer), 64, 1, 0, 86_400, 0, 86_400);
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        acl.clone(),
        vec![],
        Arc::new(layer),
        60,
    );
    let request = Message::query(0x52, ApName::from_str("ok.example").unwrap(), ApRt::A);
    server.handle(&request, &ctx()).expect("일반 경로 응답");
    assert_eq!(
        acl.0.load(Ordering::Relaxed),
        1,
        "질의 하나의 접근 판정은 한 번이어야 합니다"
    );
}

#[test]
fn lane_runtime_replacement_is_generation_atomic() {
    let old_layer =
        crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 16, 1, 0, 86_400, 0, 86_400);
    let old_cache = old_layer.handle();
    let new_layer = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 32, 1, 0, 300, 0, 300);
    let new_cache = new_layer.handle();
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        Arc::new(old_layer),
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 86_400),
        old_cache.clone(),
    )));

    let old_snapshot = server
        .features
        .load()
        .lane_runtime
        .clone()
        .expect("시작 세대");
    assert!(old_snapshot.cache.ptr_eq(&old_cache));

    update_features(&server, |features| {
        features.adopt_chain(
            crate::cache::wire::WireEntryFactory::new(0, 300),
            new_cache.clone(),
            None,
        );
        features.ddr_enabled = true;
    });
    let new_snapshot = server
        .features
        .load()
        .lane_runtime
        .clone()
        .expect("교체 세대");
    assert!(!Arc::ptr_eq(&old_snapshot, &new_snapshot));
    assert!(old_snapshot.cache.ptr_eq(&old_cache));
    assert!(new_snapshot.cache.ptr_eq(&new_cache));
    assert!(!new_snapshot.cache.ptr_eq(&old_cache));
    assert!(server.features.load().ddr_enabled);
}

#[test]
fn lane_runtime_replacement_applies_the_new_ttl_policy() {
    use onetdns_runtime::WireDisposition;

    let old_layer = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 16, 1, 0, 7, 0, 7);
    let old_cache = old_layer.handle();
    let slot = Arc::new(ResolverSlot::new(Arc::new(old_layer)));
    let server = NativeServer::new(
        shared_filter(SnapshotCell::from_pointee(
            onetdns_filter::BlockEngine::empty(BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        slot.clone(),
        60,
    )
    .with_wire_fast_path(Some((
        crate::cache::wire::WireEntryFactory::new(0, 7),
        old_cache,
    )));
    let packet = Message::query(1, ApName::from_str("ttl-swap.example").unwrap(), ApRt::A)
        .try_encode()
        .unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    assert_eq!(
        server.handle_udp_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );
    assert_eq!(Message::parse(&output.buf).unwrap().answers[0].ttl, 7);

    let new_layer = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 16, 1, 0, 31, 0, 31);
    let new_cache = new_layer.handle();
    slot.replace(Arc::new(new_layer));
    update_features(&server, |features| {
        features.wire_epoch += 1;
        features.adopt_chain(
            crate::cache::wire::WireEntryFactory::new(0, 31),
            new_cache,
            None,
        );
    });

    output.clear();
    assert_eq!(
        server.handle_udp_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );
    assert_eq!(
        Message::parse(&output.buf).unwrap().answers[0].ttl,
        31,
        "이전 wire factory나 이전 응답 캐시가 남으면 7이 나옵니다"
    );
}

#[test]
fn resolver_slot_replaces_new_requests_without_invalidating_old_handles() {
    let slot = ResolverSlot::new(Arc::new(FixedRcode(ResponseCode::ServFail.0)));
    let previous = slot.load();
    slot.replace(Arc::new(FixedRcode(ResponseCode::NoError.0)));

    assert_eq!(
        previous.resolve(&q("old.example")).unwrap().header.rcode,
        ResponseCode::ServFail.0
    );
    assert_eq!(
        slot.resolve(&q("new.example")).unwrap().header.rcode,
        ResponseCode::NoError.0
    );
}

#[test]
/// A lane with queries in flight sends new ones to the blocking path until it drains, so a reload
/// that keeps the resolver must keep the lane's runtime too.
fn lane_runtime_stays_while_its_resolver_stays() {
    let forwarder = || {
        Arc::new(Forwarder::new(
            vec![SocketAddr::from(([127, 0, 0, 1], 5399))],
            Duration::from_secs(1),
        ))
    };
    let first = forwarder();
    let layer = crate::cache::CacheLayer::new(Arc::new(FixedAnswer), 16, 1, 0, 300, 0, 300);
    let runtime = Arc::new(LaneRuntime {
        factory: None,
        cache: layer.handle(),
        resolver: Some(NativeBackend::Forward(first.clone())),
    });

    let kept = runtime.resolved_by(Some(NativeBackend::Forward(first)));
    assert!(
        Arc::ptr_eq(&kept, &runtime),
        "같은 포워더인데 런타임을 바꿨다"
    );

    let second = forwarder();
    let swapped = runtime.resolved_by(Some(NativeBackend::Forward(second.clone())));
    assert!(!Arc::ptr_eq(&swapped, &runtime));
    assert!(
        swapped.cache.ptr_eq(&runtime.cache),
        "캐시 세대는 그대로여야 한다"
    );
    assert!(matches!(
        &swapped.resolver,
        Some(NativeBackend::Forward(now)) if Arc::ptr_eq(now, &second)
    ));
    assert!(runtime.resolved_by(None).resolver.is_none());
}
