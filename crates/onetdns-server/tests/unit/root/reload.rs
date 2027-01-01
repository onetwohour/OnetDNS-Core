use super::*;

use onetdns_proto::Name;
use onetdns_resolver::backend::ForwardSlot;
use onetdns_resolver::cache::CacheLayer;
use onetdns_resolver::chain::Backend;
use onetdns_resolver::testing::over;

#[test]
fn gated_swap_tracks_emptiness() {
    let printer = || {
        Views::new(vec![NativeView {
            nets: vec!["127.0.0.1/32".parse().unwrap()],
            local_a: vec![(
                Name::from_str("printer.lan").unwrap().canonical_key(),
                Ipv4Addr::new(192, 168, 1, 5),
            )],
            ..NativeView::default()
        }])
    };
    let printer_for = |views: &Views| {
        let key = Name::from_str("printer.lan").unwrap().canonical_key();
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
            sink ^= black_box(features.hide_version as usize);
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
            sink ^= black_box(second.hide_version as usize);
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
fn a_new_chain_applies_the_new_ttl_policy() {
    let server = server_over("", Chain::default());
    let request = Message::query(
        1,
        Name::from_str("ttl-swap.example").unwrap(),
        RecordType::A,
    );
    let packet = request.try_encode().unwrap();
    let mut output = onetdns_proto::Writer::with_limit(1232);
    for longest in [7, 31] {
        let layer = CacheLayer::new(16, 1, 0, longest, 0, longest);
        let chain = over(Arc::new(FixedAnswer), layer);
        update_features(&server, |features| {
            features.wire.epoch += 1;
            features.chains = Arc::new(chain.into());
        });
        for _ in 0..2 {
            output.clear();
            server.answer_packet(&packet, &ctx(), &mut output, onetdns_runtime::Now::read());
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
    let next = Forwarder::new(vec![answering(2)], onetdns_core::test_time::WAIT);
    slot.replace(Arc::new(next));
    lane.submit(&q("new.example"));
    lane.finish();
    let mut answered: Vec<_> = lane
        .out
        .sent
        .iter()
        .map(|answer| {
            (
                answer.asked().name.to_ascii_lower(),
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
