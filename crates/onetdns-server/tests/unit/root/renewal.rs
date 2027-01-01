use super::*;

use onetdns_core::places::Pool;
use onetdns_core::poll::Poller;
use onetdns_resolver::cache::testing::*;
use onetdns_resolver::cache::{CacheHandle, CacheLayer, StaleRules};
use onetdns_resolver::testing::over;
use onetdns_runtime::LaneDisposition;

fn prefetching(upstream: Arc<Upstream>, request: &Message) -> (NativeServer, CacheHandle) {
    let cache = CacheLayer::new(1024, 1, 0, 86_400, 0, 86_400);
    let layer = over(upstream, cache.with_renewal(Some(90), None));
    let cache = layer.handle().clone();
    let old = address(request, 100, OLD);
    keep(&layer, request, old, Duration::from_secs(60));
    (server_over("", layer), cache)
}

#[test]
fn an_answer_in_use_is_renewed_once_before_it_runs_out() {
    let upstream = Upstream::held(new_address);
    let request = query("popular.example");
    let (server, cache) = prefetching(upstream.clone(), &request);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);

    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert_eq!(server.features.load().chains.default_chain().resolving(), 0);
    cache.backdate(&request, Duration::from_secs(90));
    for _ in 0..3 {
        assert_eq!(lane.submit(&request), LaneDisposition::Respond);
        assert_eq!(server.features.load().chains.default_chain().resolving(), 1);
    }
    upstream.release();
    lane.run_until(|_| {
        cache
            .remaining_secs(&request)
            .is_some_and(|left| left > 100)
    });
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    let sent: Vec<_> = lane.out.sent.iter().flat_map(addresses).collect();
    assert_eq!(sent, [OLD, OLD, OLD, OLD, NEW]);
    assert_eq!(upstream.calls(), 1);
}

#[test]
fn a_renewal_that_failed_is_tried_again_ever_later() {
    let upstream = Upstream::new(no_answer);
    let request = query("failing.example");
    let (server, cache) = prefetching(upstream.clone(), &request);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut due = cache.due(&request);
    for (calls, wait) in [(1, 1), (2, 2), (3, 4)] {
        for age in [due - 1, due] {
            cache.backdate(&request, Duration::from_secs(age.into()));
            assert_eq!(lane.submit(&request), LaneDisposition::Respond);
            lane.run_until(|_| server.features.load().chains.default_chain().resolving() == 0);
        }
        assert_eq!(upstream.calls(), calls);
        let next = cache.due(&request);
        assert!(
            next >= due + wait,
            "{due}초의 실패 뒤 {next}초에 다시 묻습니다"
        );
        due = next;
    }
    assert!(lane.out.sent.iter().all(|sent| addresses(sent) == [OLD]));
}

#[test]
fn a_new_answer_not_worth_keeping_still_ends_the_old_one() {
    let passing = |request: &Message| Some(address(request, 0, NEW));
    let upstream = Upstream::new(passing);
    let request = query("passing.example");
    let (server, cache) = prefetching(upstream.clone(), &request);
    cache.backdate(&request, Duration::from_secs(90));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    lane.run_until(|_| cache.remaining_secs(&request).is_none());
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    lane.finish();
    let sent: Vec<_> = lane.out.sent.iter().flat_map(addresses).collect();
    assert_eq!(sent, [OLD, NEW]);
}

#[test]
fn a_renewal_without_room_is_tried_again_a_second_later() {
    static NONE_LEFT: Pool = Pool::new(|| 0);
    static ENOUGH: Pool = Pool::new(|| 100);
    let upstream = Upstream::held(new_address);
    let request = query("popular.example");
    let (server, cache) = prefetching(upstream.clone(), &request);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(
        lane.submit(&query("other.example")),
        LaneDisposition::Submitted
    );
    lane.net.limit_to(&NONE_LEFT);
    let started = Instant::now();
    let due = cache.due(&request);
    cache.backdate(&request, Duration::from_secs(due.into()));
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert_eq!(
        server.features.load().chains.default_chain().resolving(),
        1,
        "묻지 못한 갱신이 남았습니다"
    );
    let next = cache.due(&request);
    let passed = started.elapsed().as_secs() as u32;
    assert!((due + 1..=due + 2 + passed).contains(&next), "{next}");
    upstream.release();
    lane.finish();
    assert_eq!(upstream.calls(), 1);

    lane.net.limit_to(&ENOUGH);
    cache.backdate(&request, Duration::from_secs(next.into()));
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    lane.run_until(|_| {
        cache
            .remaining_secs(&request)
            .is_some_and(|left| left > 100)
    });
    assert_eq!(upstream.calls(), 2);
}

#[test]
fn a_lane_gives_the_stale_answer_after_the_wait_and_goes_on_asking() {
    let patience = Duration::from_millis(300);
    let upstream = Upstream::held(new_address);
    let rules = StaleRules {
        patience: Some(patience),
        ..RULES
    };
    let layer = caching(upstream.clone(), rules);
    let cache = layer.handle().clone();
    let request = query("slow.example");
    keep_old(&layer, &request, 1);
    let server = server_over("", layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);

    let asked = Instant::now();
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(addresses(&lane.out.sent[0]), [OLD]);
    assert!(asked.elapsed() >= patience, "기다리지 않고 답했습니다");

    assert_eq!(
        lane.submit(&request),
        LaneDisposition::Respond,
        "이미 늦은 갱신을 처음부터 다시 기다립니다"
    );
    assert_eq!(addresses(&lane.out.sent[1]), [OLD]);

    upstream.release();
    lane.run_until(|_| {
        cache
            .remaining_secs(&request)
            .is_some_and(|left| left > TTL)
    });
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert_eq!(addresses(&lane.out.sent[2]), [NEW]);
    assert_eq!(upstream.calls(), 1);
}

#[test]
fn a_full_lane_gives_the_stale_answer_without_the_wait() {
    static NONE_LEFT: Pool = Pool::new(|| 0);
    let rules = StaleRules {
        patience: Some(Duration::from_secs(5)),
        ..RULES
    };
    let layer = caching(Upstream::new(new_address), rules);
    let request = query("crowded.example");
    keep_old(&layer, &request, 1);
    let server = server_over("", layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(
        lane.submit(&query("other.example")),
        LaneDisposition::Submitted
    );
    lane.net.limit_to(&NONE_LEFT);
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert_eq!(addresses(&lane.out.sent[0]), [OLD]);
    lane.finish();
}

#[test]
fn without_patience_a_lane_answers_before_it_asks() {
    let upstream = Upstream::held(new_address);
    let rules = StaleRules {
        patience: Some(Duration::ZERO),
        ..RULES
    };
    let layer = caching(upstream.clone(), rules);
    let cache = layer.handle().clone();
    let request = query("first.example");
    keep_old(&layer, &request, 1);
    let server = server_over("", layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);

    for _ in 0..3 {
        assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    }
    upstream.release();
    lane.run_until(|_| {
        cache
            .remaining_secs(&request)
            .is_some_and(|left| left > TTL)
    });
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    let sent: Vec<_> = lane.out.sent.iter().flat_map(addresses).collect();
    assert_eq!(sent, [OLD, OLD, OLD, NEW]);
    assert_eq!(upstream.calls(), 1);
}
