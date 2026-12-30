use super::*;
use crate::cache::CacheLayer;
use crate::resolver::layers::testing::*;
use crate::resolver::layers::{answer_message, ServeStaleLayer};

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::MutexGuard;
use std::time::Instant;

use onetdns_proto::{Name, RData, Record, RecordType, Soa};

/// For tests that run the passes themselves.
const NEVER: Duration = Duration::from_secs(3600);

/// A prefetch layer over a cache that asks `backend`.
fn prefetching(
    backend: Arc<dyn Resolver>,
    tick: Duration,
    cap: usize,
    min_hits: u32,
    ttl_pct: u32,
) -> PrefetchLayer {
    let cache = CacheLayer::new(backend, 1024, 1, 0, 3600, 0, 3600);
    let handle = cache.handle();
    PrefetchLayer::with_policy(
        Arc::new(cache),
        handle,
        tick,
        cap,
        min_hits,
        ttl_pct,
        Arc::default(),
    )
}

fn key(name: &str) -> FlightKey {
    FlightKey::from_request(&query(name, RecordType::A)).unwrap()
}

fn tracked_len(layer: &PrefetchLayer) -> usize {
    layer.tracked.each().map(|tracked| tracked.len()).sum()
}

/// Small maps have one shard, so its order is the whole map's.
fn whole(layer: &PrefetchLayer) -> MutexGuard<'_, BoundedMap<FlightKey, PrefetchEntry>> {
    assert_eq!(layer.tracked.each().count(), 1);
    layer.tracked.each().next().unwrap()
}

/// Tracks `name` as asked `hits` times and due at `refresh_at`.
fn put(tracked: &Tracked, name: &str, refresh_at: Uptime, hits: u32) {
    let key = key(name);
    tracked.lock(key.as_slice()).put(
        key,
        PrefetchEntry {
            refresh_at,
            expires_at: refresh_at,
            hits,
            request: query(name, RecordType::A),
        },
    );
}

/// One pass of the worker.
fn pass(layer: &PrefetchLayer, min_hits: u32) {
    let (inner, cache) = (&*layer.inner, &layer.cache);
    refresh_due(
        &layer.tracked,
        inner,
        cache,
        layer.ttl_pct,
        min_hits,
        &layer.stop,
    );
}

/// Answers with an address and a TTL that the test can change.
struct Settable {
    ttl: AtomicU32,
    address: AtomicU32,
    calls: AtomicU32,
}

impl Settable {
    fn new(ttl: u32) -> Arc<Self> {
        Arc::new(Self {
            ttl: AtomicU32::new(ttl),
            address: AtomicU32::new(Ipv4Addr::new(192, 0, 2, 1).into()),
            calls: AtomicU32::new(0),
        })
    }
}

impl Resolver for Settable {
    fn resolve(&self, req: &Message) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let question = req.questions.first()?;
        Some(answer_message(
            req.header.id,
            question.name.clone(),
            question.qtype,
            vec![Record::new(
                question.name.clone(),
                self.ttl.load(Ordering::SeqCst),
                RData::A(Ipv4Addr::from(self.address.load(Ordering::SeqCst))),
            )],
        ))
    }
}

#[test]
fn prefetch_popularity_gate() {
    let layer = prefetching(
        Mock::new(1, ResponseCode::NoError.0),
        Duration::from_millis(40),
        1024,
        2,
        10,
    );

    layer.resolve(&query("rare.test", RecordType::A));
    assert_eq!(tracked_len(&layer), 1, "질의 직후 추적됨");
    std::thread::sleep(Duration::from_millis(1300));
    assert_eq!(
        tracked_len(&layer),
        0,
        "인기 미달(hits<min_hits) 항목은 만기 시 추적 해제"
    );
}

#[test]
fn prefetch_never_tracks_zero_ttl_answers() {
    let layer = prefetching(Settable::new(0), NEVER, 16, 1, 50);
    layer.resolve(&query("zero.example", RecordType::A));
    assert!(
        tracked_len(&layer) == 0,
        "캐시할 수 없는 TTL=0 응답을 prefetch가 추적하면 안 됨"
    );
}

/// Refreshed in the order they are found, the same names could take every pass and the rest would
/// expire.
#[test]
fn a_pass_takes_the_longest_overdue_names_and_no_more() {
    let names = MAX_PREFETCH_REFRESH_BATCH * 2;
    let tracked = Tracked::maps(names);
    let now = Uptime::now();
    let name = |late: usize| format!("late-{late}.example");
    for late in 0..names {
        let refresh_at = now - Duration::from_millis(late as u64);
        put(&tracked, &name(late), refresh_at, 1);
    }

    let due: Vec<FlightKey> = take_due(&tracked, 1).map(|(_, key, _)| key).collect();
    let latest: Vec<FlightKey> = (MAX_PREFETCH_REFRESH_BATCH..names)
        .rev()
        .map(|late| key(&name(late)))
        .collect();
    assert_eq!(due.len(), MAX_PREFETCH_REFRESH_BATCH);
    assert!(
        due == latest,
        "가장 오래 밀린 이름부터 갱신해야 다음 주기에 나머지 차례가 옵니다"
    );
}

#[test]
fn prefetch_refresh_drops_entry_when_ttl_becomes_zero() {
    let layer = prefetching(Settable::new(0), NEVER, 1, 1, 50);
    put(&layer.tracked, "expires-now.example", Uptime::now(), 1);

    pass(&layer, 1);
    assert_eq!(
        tracked_len(&layer),
        0,
        "TTL=0으로 바뀐 prefetch 항목이 제거되지 않았습니다"
    );
}

#[test]
fn a_stop_cuts_a_pass_short() {
    let backend = Settable::new(60);
    let layer = prefetching(backend.clone(), NEVER, 16, 1, 50);
    put(&layer.tracked, "due.example", Uptime::now(), 1);
    layer.stop.raise();
    pass(&layer, 1);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn prefetch_rewarms_cache_before_expiry() {
    let backend = Mock::new(2, ResponseCode::NoError.0);
    let layer = prefetching(backend.clone(), Duration::from_millis(100), 1024, 1, 50);
    layer.resolve(&query("hot.test", RecordType::A));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1, "최초 미스 1회");

    std::thread::sleep(Duration::from_millis(1300));
    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        2,
        "만료(2s) 전 프리패치가 캐시를 우회해 재해석"
    );
}

#[test]
fn prefetch_hot_name_refreshes_before_expiry() {
    let backend = Mock::new(4, ResponseCode::NoError.0);
    let layer = prefetching(backend.clone(), Duration::from_millis(100), 1024, 1, 50);

    // The answer lives 4 s, so it must refresh at 2 s; queries run every 50 ms until 3.5 s,
    // before it expires.
    let request = query("hot.test", RecordType::A);
    let start = Instant::now();
    layer.resolve(&request);
    while backend.calls.load(Ordering::SeqCst) == 1 && start.elapsed() < Duration::from_millis(3500)
    {
        std::thread::sleep(Duration::from_millis(50));
        layer.resolve(&request);
    }

    assert_eq!(
        backend.calls.load(Ordering::SeqCst),
        2,
        "계속 묻는 이름이 만료 전에 갱신되지 않았습니다"
    );
}

#[test]
fn prefetch_reschedules_when_the_cache_holds_a_different_answer() {
    let backend = Settable::new(100);
    let layer = prefetching(backend.clone(), NEVER, 16, 1, 90);
    let request = query("moved.test", RecordType::A);
    let key = key("moved.test");
    layer.resolve(&request);
    let first = whole(&layer).peek(&key).unwrap().refresh_at;

    // After the flush, the new answer has only 10 s left; refreshing on the first schedule, at
    // 90 s, would come after it expires.
    backend.ttl.store(10, Ordering::SeqCst);
    layer.cache.clear();
    layer.resolve(&request);

    let tracked = whole(&layer);
    let entry = tracked.peek(&key).unwrap();
    assert!(
        entry.refresh_at < first && entry.refresh_at <= Uptime::now() + Duration::from_secs(9),
        "다른 답을 받았는데 처음 답의 일정대로 갱신합니다"
    );
    assert_eq!(entry.hits, 2);
}

/// The alias alone would set the refresh long after the cache drops the answer.
#[test]
fn a_negative_answer_behind_an_alias_is_refreshed_before_it_expires() {
    /// An alias good for 120 s to a name without addresses, which the SOA keeps for 5 s.
    struct AliasToNothing;
    impl Resolver for AliasToNothing {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let question = req.questions.first()?;
            let target = Name::from_str("empty.example").unwrap();
            let alias = Record::new(question.name.clone(), 120, RData::Cname(target));
            let mut answer = answer_message(
                req.header.id,
                question.name.clone(),
                question.qtype,
                vec![alias],
            );
            answer.authorities.push(Record::new(
                Name::from_str("example").unwrap(),
                3600,
                RData::soa(Soa {
                    mname: Name::from_str("ns1.example").unwrap(),
                    rname: Name::from_str("hostmaster.example").unwrap(),
                    serial: 1,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: 5,
                }),
            ));
            Some(answer)
        }
    }

    let layer = prefetching(Arc::new(AliasToNothing), NEVER, 16, 1, 90);
    layer.resolve(&query("alias.example", RecordType::A));
    let refresh_at = whole(&layer)
        .peek(&key("alias.example"))
        .expect("별칭이 붙은 부정 응답도 추적해야 합니다")
        .refresh_at;
    assert!(
        refresh_at <= Uptime::now() + Duration::from_secs(5),
        "캐시가 5초 뒤에 버릴 답의 갱신을 {:?} 뒤로 잡았습니다",
        refresh_at.saturating_duration_since(Uptime::now())
    );
}

#[test]
fn prefetch_hot_name_replaces_cold_entry() {
    let layer = prefetching(Mock::new(60, ResponseCode::NoError.0), NEVER, 2, 1, 90);

    layer.resolve(&query("cold-1.test", RecordType::A));
    layer.resolve(&query("cold-2.test", RecordType::A));
    layer.resolve(&query("hot.test", RecordType::A));
    assert!(
        whole(&layer).contains_key(&key("hot.test")),
        "꽉 찬 뒤에 묻기 시작한 이름을 받지 않습니다"
    );

    // Each name asked once evicts an old name, not the one asked again meanwhile.
    layer.resolve(&query("cold-3.test", RecordType::A));
    layer.resolve(&query("hot.test", RecordType::A));
    layer.resolve(&query("cold-4.test", RecordType::A));

    let tracked = whole(&layer);
    assert_eq!(
        tracked.peek(&key("hot.test")).map(|entry| entry.hits),
        Some(2),
        "계속 묻는 이름이 한 번만 물은 이름에 밀려났습니다"
    );
    assert!(tracked.contains_key(&key("cold-4.test")));
    assert_eq!(tracked.len(), 2);
}

/// With a minimum hit count of 0, names nobody asks keep being prefetched. If those refreshes
/// bumped the eviction order, a name a client just asked would be evicted instead.
#[test]
fn prefetch_refresh_does_not_keep_an_unasked_name() {
    let layer = prefetching(Mock::new(60, ResponseCode::NoError.0), NEVER, 2, 0, 90);
    put(&layer.tracked, "unasked.test", Uptime::now(), 0);
    layer.resolve(&query("asked.test", RecordType::A));

    pass(&layer, 0);
    assert!(
        whole(&layer)
            .peek(&key("unasked.test"))
            .is_some_and(|entry| entry.refresh_at > Uptime::now()),
        "대조군이 무효입니다: 만기가 된 이름을 미리 묻지 않았습니다"
    );

    layer.resolve(&query("new.test", RecordType::A));
    let tracked = whole(&layer);
    assert!(
        tracked.contains_key(&key("asked.test")),
        "미리 물은 이름 대신 클라이언트가 물은 이름이 밀려났습니다"
    );
    assert!(!tracked.contains_key(&key("unasked.test")));
}

/// As when the cache is cleared during the refresh and a query asks again.
#[test]
fn a_refresh_leaves_a_schedule_set_meanwhile() {
    /// Sets the name's next refresh while its refresh runs, then fails.
    struct Rescheduled<'a>(&'a Tracked);
    impl Resolver for Rescheduled<'_> {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let key = FlightKey::from_request(req)?;
            let mut tracked = self.0.lock(key.as_slice());
            tracked
                .peek_mut(&key)
                .unwrap()
                .schedule(Uptime::now(), 100, 90);
            None
        }
    }

    let tracked = Tracked::maps(16);
    let cache = CacheLayer::new(Settable::new(0), 16, 1, 0, 3600, 0, 3600).handle();
    put(&tracked, "asked-again.test", Uptime::now(), 1);
    let (due_at, key, request) = take_due(&tracked, 1).next().unwrap();
    refresh(
        &tracked,
        &Rescheduled(&tracked),
        &cache,
        90,
        (due_at, &key, &request),
    );
    assert!(
        tracked.lock(key.as_slice()).contains_key(&key),
        "갱신하는 동안 질의가 새로 잡은 일정을 지웠습니다"
    );
}

/// Otherwise the first query after expiry gets the old answer while the cache below holds the new
/// one.
#[test]
fn a_refresh_reaches_the_stale_answers_too() {
    let backend = Settable::new(2);
    let cache = CacheLayer::new(backend.clone(), 1024, 1, 0, 3600, 0, 3600);
    let handle = cache.handle();
    let stale = ServeStaleLayer::new(
        Arc::new(cache),
        handle.clone(),
        Duration::from_secs(60),
        16,
        0,
        3600,
        30,
        false,
        None,
        true,
    );
    let layer = PrefetchLayer::with_policy(
        Arc::new(stale),
        handle,
        Duration::from_millis(100),
        16,
        1,
        50,
        Arc::default(),
    );

    let request = query("renumbered.test", RecordType::A);
    let start = Instant::now();
    layer.resolve(&request);
    let moved = Ipv4Addr::new(198, 51, 100, 7);
    backend.address.store(moved.into(), Ordering::SeqCst);
    crate::testing::wait_until("만료 전에 갱신하지 않았습니다", || {
        backend.calls.load(Ordering::SeqCst) == 2
    });
    std::thread::sleep(Duration::from_millis(2100).saturating_sub(start.elapsed()));

    let answer = layer.resolve(&request).unwrap();
    assert_eq!(
        first_a(&answer),
        moved,
        "미리 가져온 새 답이 있는데 만료된 이전 답을 내보냈습니다"
    );
}

#[test]
fn dropping_prefetch_layer_wakes_and_releases_background_state() {
    let layer = prefetching(Mock::new(60, ResponseCode::NoError.0), NEVER, 16, 1, 50);
    let tracked = Arc::downgrade(&layer.tracked);
    drop(layer);
    crate::testing::wait_until(
        "prefetch layer drop 후 background worker가 상태를 계속 보유함",
        || tracked.upgrade().is_none(),
    );
}
