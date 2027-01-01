use super::*;

use std::sync::atomic::Ordering;
use std::time::Duration;

use onetdns_proto::{Name, RecordType, ResponseCode};

use crate::chain::Chain;
use crate::layers::testing::*;
use crate::net::Cx;
use crate::testing::wait;
use crate::trace::Trace;

#[test]
fn name_ratelimit_caps_cache_miss_per_name() {
    let layer = NameRateLimitLayer::new(3, 2);
    let start = Uptime::now();
    let is_refused = |name: &str, now| {
        let refusal = layer.refusal(&query(name, RecordType::A), now);
        refusal.is_some_and(|answer| {
            assert_eq!(answer.header.rcode, ResponseCode::ServFail.0);
            true
        })
    };
    for now in [start, start + Duration::from_secs(1)] {
        let refused = [0, 1, 2, 3, 4].map(|i| is_refused(&format!("r{i}.victim.com"), now));
        assert_eq!(refused, [false, false, false, true, true]);
        assert!(!is_refused("a.other.com", now));
    }
}

#[test]
fn name_ratelimit_includes_response_cache_hits() {
    let inner = Mock::new(7, 0);
    let cache = over(
        inner.clone(),
        crate::cache::CacheLayer::new(8, 1, 0, 3_600, 0, 3_600),
    );
    let chain: Chain = over(cache, NameRateLimitLayer::new(1, 2)).into();
    let request = query("hot.victim.example", RecordType::A);
    chain.resolve_outcome(&request);
    let trace = Trace::default();
    let rcodes = wait(async |net| {
        let cx = Cx { net, trace: &trace };
        let mut rcodes = Vec::new();
        for _ in 0..3 {
            let answer = chain.resolve(&cx, &request).await.into_response();
            rcodes.push(answer.unwrap().header.rcode);
        }
        rcodes
    });
    // The first may be in a later second than the query that filled the cache.
    assert_eq!(rcodes[1..], [ResponseCode::ServFail.0; 2]);
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_flood_of_names_does_not_use_up_another_names_limit() {
    const PER_SEC: u32 = 20;
    let layer = NameRateLimitLayer {
        counters: new_counters(PER_SEC, 1, usize::MAX),
        ..NameRateLimitLayer::new(PER_SEC, 2)
    };
    let name = |at: usize| Name::from_str(&format!("n{at}.example")).unwrap();
    let flood = COUNTS_PER_CORE / 2;
    for at in 0..flood {
        layer.allow_in(&name(at), 7);
    }
    let refused = (flood..flood + 1_000)
        .filter(|at| !layer.allow_in(&name(*at), 7))
        .count();
    assert_eq!(refused, 0, "다른 이름의 질의가 한도를 써 버렸습니다");
}

#[test]
fn one_full_counter_refuses_no_name() {
    const PER_SEC: u32 = 10_000;
    let layer = NameRateLimitLayer {
        counters: new_counters(PER_SEC, 1, 64 * size_of::<AtomicU64>()),
        ..NameRateLimitLayer::new(PER_SEC, 2)
    };
    layer.counters[0].store(7 << 32 | u64::from(PER_SEC), Ordering::Relaxed);
    let refused = (0..1_000)
        .map(|at| Name::from_str(&format!("n{at}.example")).unwrap())
        .filter(|name| !layer.allow_in(name, 7))
        .count();
    assert_eq!(refused, 0);
}

#[test]
fn the_counters_stay_within_their_memory() {
    assert_eq!(new_counters(1, 64, 100 * size_of::<AtomicU64>()).len(), 64);
    assert_eq!(new_counters(1, 64, 0).len(), 2);
    assert_eq!(new_counters(u32::MAX >> 1, 1, usize::MAX).len(), 2);
}

#[test]
fn a_flooded_name_stops_writing_its_counters_and_recovers_next_second() {
    let layer = NameRateLimitLayer::new(2, 2);
    let name = Name::from_str("x.flood.example").unwrap();
    let allowed = (0..10).filter(|_| layer.allow_in(&name, 7)).count();
    assert_eq!(allowed, 2, "한도만큼만 허용해야 합니다");
    let used: Vec<u64> = layer
        .counters
        .iter()
        .map(|counter| counter.load(Ordering::Relaxed))
        .filter(|value| *value != 0)
        .collect();
    assert_eq!(
        used,
        vec![7 << 32 | 2; 2],
        "한도를 넘은 뒤에는 카운터에 더 쓰지 않아야 합니다"
    );
    assert!(layer.allow_in(&name, 8), "다음 초에는 다시 허용해야 합니다");
    assert!(
        layer.allow_in(&Name::from_str("other.example").unwrap(), 7),
        "다른 이름은 제한에 걸리지 않아야 합니다"
    );
}
