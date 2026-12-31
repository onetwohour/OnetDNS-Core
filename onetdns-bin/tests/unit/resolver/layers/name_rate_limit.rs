use super::*;
use crate::resolver::layers::testing::*;
use std::sync::atomic::Ordering;

use onetdns_proto::{Name, RecordType, ResponseCode};

#[test]
fn name_ratelimit_caps_cache_miss_per_name() {
    let within_a_second = || {
        let second = this_second();
        let inner = Mock::new(7, 0);
        let layer = over(inner.clone(), NameRateLimitLayer::new(3, 2));
        let is_answered = |name: &str| {
            let answer = layer.resolve(&query(name, RecordType::A)).unwrap();
            answer.header.rcode != ResponseCode::ServFail.0
        };
        let answered = (0..10).filter(|i| is_answered(&format!("r{i}.victim.com")));
        let answered = answered.count();
        let calls = inner.calls.load(Ordering::SeqCst);
        let other = is_answered("a.other.com");
        (this_second() == second).then_some((answered, calls, other))
    };
    let mut runs = std::iter::repeat_with(within_a_second).take(100).flatten();
    assert_eq!(runs.next(), Some((3, 3, true)));
}

#[test]
fn name_ratelimit_includes_response_cache_hits() {
    let inner = Mock::new(7, 0);
    let cache = over(
        inner.clone(),
        crate::cache::CacheLayer::new(8, 1, 0, 3_600, 0, 3_600),
    );
    let layer = over(cache, NameRateLimitLayer::new(1, 2));
    let mut limited = 0;
    for _ in 0..4 {
        let response = layer
            .resolve(&query("hot.victim.example", RecordType::A))
            .unwrap();
        limited += usize::from(response.header.rcode == ResponseCode::ServFail.0);
    }
    assert!(
        limited >= 2,
        "초 경계가 한 번 끼어도 캐시 히트가 이름 제한을 우회하면 안 됨"
    );
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        1,
        "허용된 후속 질의는 응답 캐시에서 처리"
    );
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
