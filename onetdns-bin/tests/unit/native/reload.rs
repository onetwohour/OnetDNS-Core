use super::*;
use crate::cache::wire::WireEntryFactory;
use crate::cache::CacheLayer;
use crate::resolver::chain::Backend;
use crate::resolver::testing::over;
use crate::testing::upstream_answering;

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
        wire.handle_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
        WireDisposition::Respond
    );
    out.clear();
    wire.features.take_test_loads();
    assert_eq!(
        wire.handle_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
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
        wire.handle_wire(&packet, &ctx(), &mut out, onetdns_runtime::Now::read()),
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
    let layer = over(
        Arc::new(ShapedAnswer),
        crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
    );
    let server = NativeServer::over(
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
fn a_new_chain_comes_with_its_own_cache() {
    let chain = || {
        over(
            Arc::new(FixedAnswer),
            CacheLayer::new(16, 1, 0, 300, 0, 300),
        )
    };
    let server = server_over("", chain());
    let started = server.features.load();
    update_features(&server, |features| {
        features.adopt_chain(chain().into(), WireEntryFactory::new(0, 300));
    });
    let adopted = server.features.load();
    assert!(!Arc::ptr_eq(&started.chain, &adopted.chain));
    let (_, wire) = adopted.wire.as_ref().unwrap();
    assert!(wire.ptr_eq(adopted.chain.cache().unwrap()));
    assert!(!wire.ptr_eq(started.chain.cache().unwrap()));
}

#[test]
fn a_new_chain_applies_the_new_ttl_policy() {
    use onetdns_runtime::WireDisposition;

    let server = server_over("", Chain::default());
    let request = Message::query(1, ApName::from_str("ttl-swap.example").unwrap(), ApRt::A);
    let packet = request.try_encode().unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    for longest in [7, 31] {
        let layer = CacheLayer::new(16, 1, 0, longest, 0, longest);
        let chain = over(Arc::new(FixedAnswer), layer).into();
        update_features(&server, |features| {
            features.wire_epoch += 1;
            features.adopt_chain(chain, WireEntryFactory::new(0, longest));
        });
        for _ in 0..2 {
            output.clear();
            assert_eq!(
                server.handle_wire(&packet, &ctx(), &mut output, onetdns_runtime::Now::read()),
                WireDisposition::Respond
            );
            let answer = Message::parse(&output.buf).unwrap();
            assert_eq!(answer.answers[0].ttl, longest);
        }
    }
}

#[test]
fn a_replaced_forwarder_answers_what_it_was_asked() {
    let answering = |last| upstream_answering(Ipv4Addr::new(192, 0, 2, last));
    let slot = ForwardSlot::new(forwarding_to(answering(1)));
    let server = server_over("", Backend::Forward(slot.clone()));
    let poller = onetdns_core::poll::Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    lane.submit(&q("old.example"));
    let next = Forwarder::new(vec![answering(2)], Duration::from_secs(2));
    slot.replace(Arc::new(next));
    lane.submit(&q("new.example"));
    lane.finish();
    let mut answered: Vec<_> = lane
        .out
        .sent
        .iter()
        .map(|answer| {
            (
                answer.questions[0].name.to_ascii_lower(),
                &answer.answers[0].rdata,
            )
        })
        .collect();
    answered.sort_by(|a, b| a.0.cmp(&b.0));
    let address = |last| onetdns_proto::RData::A(Ipv4Addr::new(192, 0, 2, last));
    assert_eq!(
        answered,
        [
            ("new.example".to_string(), &address(2)),
            ("old.example".to_string(), &address(1))
        ]
    );
}
