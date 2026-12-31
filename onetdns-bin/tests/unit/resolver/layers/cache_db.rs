use super::*;
use crate::cache::redis::testing::{Behavior, FakeRedis};
use crate::cache::redis::RedisOptions;
use crate::resolver::layers::testing::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use onetdns_core::poll::Poller;
use onetdns_core::upstream::Pool;
use onetdns_proto::{Name, RData, Record, RecordType, ResponseCode};
use onetdns_runtime::LaneDisposition;

use crate::native::backend::Resolver;
use crate::native::testing::{server_over, TestLane};
use crate::resolver::layers::answer_message;

const SECRET: &str = "0123456789abcdef0123456789abcdef";
const OFFLINE: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);

fn ds(key_tag: u16) -> Ds {
    Ds {
        key_tag,
        algorithm: 8,
        digest_type: 2,
        digest: vec![key_tag as u8; 32],
    }
}

fn anchors(set: Vec<Ds>) -> Arc<SnapshotCell<Vec<Ds>>> {
    Arc::new(SnapshotCell::new(Arc::new(set)))
}

fn cachedb_layer(
    inner: Arc<dyn Resolver>,
    redis: SocketAddr,
    secret: &str,
    context: &str,
    handles: Vec<Arc<SnapshotCell<Vec<Ds>>>>,
) -> Over<CacheDbLayer> {
    over(inner, cachedb(redis, secret, context, handles))
}

fn cachedb(
    redis: SocketAddr,
    secret: &str,
    context: &str,
    handles: Vec<Arc<SnapshotCell<Vec<Ds>>>>,
) -> CacheDbLayer {
    let client = RedisClient::start(RedisOptions {
        server: redis.into(),
        tls: None,
        auth: None,
    })
    .unwrap();
    if redis != OFFLINE {
        client.wait_until_connected();
    }
    CacheDbLayer::new(
        Arc::new(client),
        CacheDbScope {
            secret: secret.into(),
            context: context.to_string(),
            anchors: handles,
        },
        60,
        0,
        3600,
    )
}

fn offline(context: &str) -> Over<CacheDbLayer> {
    cachedb_layer(EmptyMock::new(false), OFFLINE, SECRET, context, Vec::new())
}

fn key_of(layer: &CacheDbLayer, request: &Message) -> Vec<u8> {
    layer.namespace().key(request).unwrap()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn cachedb_key_normalizes() {
    let layer = offline("ctx");
    let upper = key_of(&layer, &query("Example.COM", RecordType::A));
    let lower = key_of(&layer, &query("example.com", RecordType::A));
    assert_eq!(upper, lower, "0x20 대소문자는 동일 키로 정규화되어야 함");
    let scoped = upper.strip_prefix(SHARED_KEY_PREFIX.as_bytes()).unwrap();
    assert!(scoped[..NAMESPACE_HEX].iter().all(u8::is_ascii_hexdigit));
    assert_eq!(scoped[NAMESPACE_HEX], b':');
    let aaaa = key_of(&layer, &query("example.com", RecordType::AAAA));
    assert_ne!(lower, aaaa, "qtype가 다르면 키가 분리되어야 함");
}

#[test]
fn cachedb_key_separates_contexts_secrets_and_anchors() {
    let request = query("example.com", RecordType::A);
    let key = |secret: &str, context: &str, set: Vec<Ds>| {
        key_of(
            &cachedb_layer(
                EmptyMock::new(false),
                OFFLINE,
                secret,
                context,
                vec![anchors(set)],
            ),
            &request,
        )
    };
    let original = key(SECRET, "ctx", vec![ds(1), ds(2)]);
    assert_ne!(
        original,
        key(SECRET, "other", vec![ds(1), ds(2)]),
        "context"
    );
    assert_ne!(
        original,
        key(
            "fedcba9876543210fedcba9876543210",
            "ctx",
            vec![ds(1), ds(2)]
        ),
        "secret"
    );
    assert_ne!(original, key(SECRET, "ctx", vec![ds(1)]), "anchors");
    assert_eq!(
        original,
        key(SECRET, "ctx", vec![ds(2), ds(1), ds(2)]),
        "anchor order"
    );
}

#[test]
fn cachedb_accepts_only_matching_complete_positive_envelopes() {
    let request = query("cache.example", RecordType::A);
    let q = request.questions[0].clone();
    let mut response = answer_message(
        request.header.id,
        q.name.clone(),
        q.qtype,
        vec![Record::new(
            q.name.clone(),
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )],
    );
    assert!(!response_not_cacheable(&request, &response));

    response.header.response = false;
    assert!(response_not_cacheable(&request, &response));
    response.header.response = true;
    response.header.truncated = true;
    assert!(response_not_cacheable(&request, &response));
    response.header.truncated = false;
    response.header.rcode = ResponseCode::NXDomain.0;
    assert!(response_not_cacheable(&request, &response));
    response.header.rcode = ResponseCode::NoError.0;
    response.questions[0].qtype = RecordType::AAAA;
    assert!(response_not_cacheable(&request, &response));
    response.questions[0] = q;
    response.answers[0].name = Name::from_str("attacker.example").unwrap();
    assert!(response_not_cacheable(&request, &response));
}

#[test]
fn cachedb_envelope_binds_key_time_and_response() {
    let layer = offline("ctx");
    let key = key_of(&layer, &query("cache.example", RecordType::A));
    let sealed = layer.seal(&key, 1_700_000_000, b"wire");
    assert_eq!(
        layer.open(&key, &sealed),
        Some((1_700_000_000, b"wire".as_slice()))
    );

    let other_key = key_of(&layer, &query("other.example", RecordType::A));
    assert!(
        layer.open(&other_key, &sealed).is_none(),
        "moved to another key"
    );
    for index in [0, MAC_LEN, MAC_LEN + 8] {
        let mut tampered = sealed.clone();
        tampered[index] ^= 1;
        assert!(layer.open(&key, &tampered).is_none(), "byte {index}");
    }
    assert!(
        layer.open(&key, &sealed[..MAC_LEN + 7]).is_none(),
        "truncated"
    );
    let stranger = cachedb_layer(
        EmptyMock::new(false),
        SocketAddr::from(([127, 0, 0, 1], 1)),
        "fedcba9876543210fedcba9876543210",
        "ctx",
        Vec::new(),
    );
    assert!(stranger.open(&key, &sealed).is_none(), "different secret");
}

#[test]
fn the_longest_value_seals_a_message_of_the_largest_size() {
    let sealed = offline("ctx").seal(b"key", 0, &[0; MAX_DNS_WIRE_LEN]);
    assert_eq!(sealed.len(), LONGEST_SHARED_VALUE);
}

#[test]
fn cachedb_rejects_future_timestamp_and_ages_each_section() {
    let request = query("cache.example", RecordType::A);
    let q = request.questions[0].clone();
    let mut response = answer_message(
        request.header.id,
        q.name.clone(),
        q.qtype,
        vec![Record::new(
            q.name,
            100,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )],
    );
    response.additionals.push(Record::new(
        Name::from_str("ns.cache.example").unwrap(),
        1,
        RData::A(Ipv4Addr::new(192, 0, 2, 53)),
    ));
    let now = now();
    let wire = response.try_encode().unwrap();

    assert!(CacheDbLayer::decode_value(now + 60, &wire, u64::MAX).is_none());

    let (decoded, elapsed) =
        CacheDbLayer::decode_value(now.saturating_sub(2), &wire, u64::MAX).unwrap();
    assert!(elapsed >= 2);
    assert!(decoded.answers[0].ttl <= 98);
    assert!(decoded.additionals.is_empty());
}

#[test]
fn cachedb_max_ttl_is_an_absolute_age_cap() {
    let request = query("cache.example", RecordType::A);
    let q = request.questions[0].clone();
    let response = answer_message(
        request.header.id,
        q.name.clone(),
        q.qtype,
        vec![Record::new(
            q.name,
            300,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        )],
    );
    let wire = response.try_encode().unwrap();

    let (decoded, elapsed) = CacheDbLayer::decode_value(now().saturating_sub(2), &wire, 5).unwrap();
    let remaining_cap = 5u64.saturating_sub(elapsed) as u32;
    assert!(
        decoded.answers[0].ttl <= remaining_cap,
        "max_ttl은 삽입 뒤 경과 시간만큼 줄어야 합니다: elapsed={elapsed}, ttl={}",
        decoded.answers[0].ttl
    );
}

#[test]
fn peer_with_the_same_scope_serves_the_shared_answer() {
    let fake = FakeRedis::start(Behavior::default());
    let request = query("shared.example", RecordType::A);
    let writer_inner = Mock::new(60, 0);
    let writer = cachedb_layer(
        writer_inner.clone(),
        fake.addr,
        SECRET,
        "ctx",
        vec![anchors(vec![ds(1)])],
    );
    assert!(writer.resolve(&request).is_some());
    writer.redis.wait_for_writes();
    assert_eq!(fake.keys().len(), 1);

    let reader_inner = Mock::new(70, 0);
    let reader = cachedb_layer(
        reader_inner.clone(),
        fake.addr,
        SECRET,
        "ctx",
        vec![anchors(vec![ds(1)])],
    );
    let answer = reader.resolve(&request).unwrap();
    assert_eq!(first_a(&answer), Ipv4Addr::new(60, 60, 60, 60));
    assert_eq!(reader_inner.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn a_lane_answers_from_the_shared_cache() {
    let fake = FakeRedis::start(Behavior::default());
    let shared = || cachedb(fake.addr, SECRET, "ctx", Vec::new());
    let request = query("shared.example", RecordType::A);
    let inner = Mock::new(60, 0);
    let writer = over(inner.clone(), shared());
    assert!(writer.resolve(&request).is_some());
    writer.redis.wait_for_writes();

    let server = server_over("", over(inner.clone(), shared()));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(first_a(&lane.out.sent[0]), Ipv4Addr::new(60, 60, 60, 60));
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_full_lane_does_not_ask_the_shared_cache() {
    static NONE_LEFT: Pool = Pool::new(|| 0);
    let server = server_over("", offline("ctx"));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    lane.net.limit_to(&NONE_LEFT);
    let mut submit = |name| lane.submit(&query(name, RecordType::A));
    assert_eq!(submit("one.example"), LaneDisposition::Submitted);
    assert_eq!(submit("two.example"), LaneDisposition::Full);
    lane.finish();
}

#[test]
fn forged_value_is_rejected_and_replaced() {
    let fake = FakeRedis::start(Behavior::default());
    let request = query("bank.example", RecordType::A);
    let inner = Mock::new(60, 0);
    let honest = cachedb_layer(inner.clone(), fake.addr, SECRET, "ctx", Vec::new());
    let key = key_of(&honest, &request);

    let q = request.questions[0].clone();
    let forged = answer_message(
        request.header.id,
        q.name.clone(),
        q.qtype,
        vec![Record::new(
            q.name,
            300,
            RData::A(Ipv4Addr::new(203, 0, 113, 66)),
        )],
    );
    let mut value = vec![0u8; MAC_LEN];
    value.extend_from_slice(&now().to_be_bytes());
    value.extend_from_slice(&forged.try_encode().unwrap());
    fake.insert(key.clone(), value);

    let answer = honest.resolve(&request).unwrap();
    assert_eq!(first_a(&answer), Ipv4Addr::new(60, 60, 60, 60));
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(honest.rejected.load(Ordering::Relaxed), 1);
    honest.redis.wait_for_writes();
    let replaced = fake.value(&key).unwrap();
    assert!(honest.open(&key, &replaced).is_some());
    assert_eq!(
        fake.commands.load(Ordering::Acquire),
        2,
        "the lookup and one store"
    );
}

#[test]
fn the_local_cache_keeps_a_shared_answer_no_longer_than_it_has_left() {
    let fake = FakeRedis::start(Behavior::default());
    let request = query("aged.example", RecordType::A);
    let inner = Mock::new(60, 0);
    let shared = cachedb_layer(inner.clone(), fake.addr, SECRET, "ctx", Vec::new());
    let key = key_of(&shared, &request);
    let wire = inner.resolve(&request).unwrap().try_encode().unwrap();
    fake.insert(key.clone(), shared.seal(&key, now() - 55, &wire));
    let local = over(
        shared,
        crate::cache::CacheLayer::new(128, 1, 30, 3600, 0, 60),
    );

    assert!(local.resolve(&request).is_some());
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    let left = local.handle().remaining_secs(&request).unwrap();
    assert!(left <= 5, "공유 캐시에 남은 수명보다 오래 둡니다: {left}초");
}

#[test]
fn a_refresh_asks_past_the_shared_answer() {
    let fake = FakeRedis::start(Behavior::default());
    let request = query("refresh.example", RecordType::A);
    let inner = Mock::new(200, 0);
    let shared = cachedb_layer(inner.clone(), fake.addr, SECRET, "ctx", Vec::new());
    let key = key_of(&shared, &request);
    let wire = inner.resolve(&request).unwrap().try_encode().unwrap();
    fake.insert(key.clone(), shared.seal(&key, now(), &wire));
    let redis = shared.redis.clone();
    let ecs = over(shared, crate::resolver::layers::EcsLayer::strip());
    let local = over(ecs, crate::cache::CacheLayer::new(128, 1, 0, 3600, 0, 60));

    local.renew(&request);
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        2,
        "갱신이 공유 캐시의 옛 답으로 끝났습니다"
    );
    redis.wait_for_writes();
    assert_eq!(
        fake.commands.load(Ordering::Acquire),
        1,
        "갱신한 답만 써야 합니다"
    );
}

#[test]
fn a_lowered_expiry_holds_for_values_stored_before() {
    let fake = FakeRedis::start(Behavior::default());
    let request = query("kept.example", RecordType::A);
    let inner = Mock::new(200, 0);
    let lowered = CacheDbLayer {
        expire_secs: 30,
        ..cachedb(fake.addr, SECRET, "ctx", Vec::new())
    };
    let layer = over(inner.clone(), lowered);
    let key = key_of(&layer, &request);
    let wire = inner.resolve(&request).unwrap().try_encode().unwrap();
    fake.insert(key.clone(), layer.seal(&key, now() - 40, &wire));

    assert!(layer.resolve(&request).is_some());
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        2,
        "줄어든 보관 한도를 넘긴 공유 값을 썼습니다"
    );
}

#[test]
fn an_unusable_value_is_left_to_expire() {
    let fake = FakeRedis::start(Behavior::default());
    let request = query("gone.example", RecordType::A);
    let layer = cachedb_layer(
        Mock::new(60, ResponseCode::NXDomain.0),
        fake.addr,
        SECRET,
        "ctx",
        Vec::new(),
    );
    let key = key_of(&layer, &request);
    fake.insert(key.clone(), b"not an envelope".to_vec());

    assert!(layer.resolve(&request).is_some());
    layer.redis.wait_for_writes();
    assert!(
        fake.value(&key).is_some(),
        "다른 서버가 썼을 수 있는 값을 지웠습니다"
    );
    assert_eq!(layer.rejected.load(Ordering::Relaxed), 1);
    assert_eq!(fake.commands.load(Ordering::Acquire), 1);
}

#[test]
fn genuine_value_moved_to_another_context_is_rejected() {
    let fake = FakeRedis::start(Behavior::default());
    let request = query("moved.example", RecordType::A);
    let unvalidated = cachedb_layer(Mock::new(60, 0), fake.addr, SECRET, "forward", Vec::new());
    assert!(unvalidated.resolve(&request).is_some());
    unvalidated.redis.wait_for_writes();
    let source = key_of(&unvalidated, &request);

    let inner = Mock::new(70, 0);
    let strict = cachedb_layer(
        inner.clone(),
        fake.addr,
        SECRET,
        "forward;dnssec=strict",
        Vec::new(),
    );
    let target = key_of(&strict, &request);
    assert_ne!(source, target);
    fake.insert(target, fake.value(&source).unwrap());

    let answer = strict.resolve(&request).unwrap();
    assert_eq!(first_a(&answer), Ipv4Addr::new(70, 70, 70, 70));
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
    assert_eq!(strict.rejected.load(Ordering::Relaxed), 1);
}

#[test]
fn a_resolved_answer_sets_how_long_a_lookup_may_take() {
    let fake = FakeRedis::start(Behavior::default());
    let layer = cachedb_layer(Mock::new(60, 0), fake.addr, SECRET, "ctx", Vec::new());
    let before = layer.redis.patience();
    assert!(layer
        .resolve(&query("timed.example", RecordType::A))
        .is_some());
    assert!(layer.redis.patience() < before);
}

#[test]
fn anchor_update_moves_to_a_new_namespace() {
    let fake = FakeRedis::start(Behavior::default());
    let request = query("anchored.example", RecordType::A);
    let handle = anchors(vec![ds(1)]);
    let inner = Mock::new(60, 0);
    let layer = cachedb_layer(
        inner.clone(),
        fake.addr,
        SECRET,
        "ctx",
        vec![handle.clone()],
    );
    assert!(layer.resolve(&request).is_some());
    layer.redis.wait_for_writes();
    layer.redis.forget_resolving_time();
    let before = key_of(&layer, &request);
    assert!(fake.value(&before).is_some());

    handle.store(Arc::new(vec![ds(1), ds(2)]));
    let after = key_of(&layer, &request);
    assert_ne!(before, after);
    assert!(layer.resolve(&request).is_some());
    assert_eq!(
        inner.calls.load(Ordering::SeqCst),
        2,
        "the old namespace must not answer"
    );
    layer.redis.wait_for_writes();
    assert!(fake.value(&after).is_some());
}

struct AnchorsChangeDuringResolution {
    handle: Arc<SnapshotCell<Vec<Ds>>>,
    inner: Arc<Mock>,
}

impl Resolver for AnchorsChangeDuringResolution {
    fn resolve(&self, req: &Message) -> Option<Message> {
        self.handle.store(Arc::new(vec![ds(9)]));
        self.inner.resolve(req)
    }
}

#[test]
fn anchor_change_during_resolution_skips_the_store() {
    let fake = FakeRedis::start(Behavior::default());
    let handle = anchors(vec![ds(1)]);
    let inner = Arc::new(AnchorsChangeDuringResolution {
        handle: handle.clone(),
        inner: Mock::new(60, 0),
    });
    let layer = cachedb_layer(inner, fake.addr, SECRET, "ctx", vec![handle]);
    assert!(layer
        .resolve(&query("racing.example", RecordType::A))
        .is_some());
    layer.redis.wait_for_writes();
    assert!(fake.keys().is_empty());
    assert_eq!(fake.commands.load(Ordering::Acquire), 1, "only the lookup");
}

#[test]
fn cachedb_does_not_store_an_oversized_response() {
    struct Oversized;
    impl Resolver for Oversized {
        fn resolve(&self, req: &Message) -> Option<Message> {
            let q = req.questions.first()?;
            Some(answer_message(
                req.header.id,
                q.name.clone(),
                q.qtype,
                vec![Record::new(
                    q.name.clone(),
                    300,
                    RData::Unknown(65280, vec![0; 65_500]),
                )],
            ))
        }
    }
    let fake = FakeRedis::start(Behavior::default());
    let request = query("large.cache.example", RecordType(65280));
    let layer = cachedb_layer(Arc::new(Oversized), fake.addr, SECRET, "ctx", Vec::new());
    assert!(layer.resolve(&request).is_some());
    layer.redis.wait_for_writes();
    assert!(fake.keys().is_empty());
}

#[test]
fn cachedb_does_not_share_an_answer_with_a_nameserver_rule() {
    struct Ruled;
    impl Resolver for Ruled {
        fn resolve(&self, _req: &Message) -> Option<Message> {
            None
        }

        fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
            let q = req.questions.first().unwrap();
            let answer = Record::new(q.name.clone(), 300, RData::A(Ipv4Addr::new(192, 0, 2, 80)));
            ResolveOutcome::NsRule(
                answer_message(req.header.id, q.name.clone(), q.qtype, vec![answer]),
                onetdns_core::FilterVerdict::Drop,
            )
        }
    }
    let fake = FakeRedis::start(Behavior::default());
    let request = query("ruled.cache.example", RecordType::A);
    let layer = cachedb_layer(Arc::new(Ruled), fake.addr, SECRET, "ctx", Vec::new());
    assert!(matches!(
        layer.resolve_outcome(&request),
        ResolveOutcome::NsRule(..)
    ));
    layer.redis.wait_for_writes();
    assert!(
        fake.keys().is_empty(),
        "공유 캐시를 읽는 서버는 규칙을 적용하지 않으니 규칙이 붙은 답을 두면 안 됩니다"
    );
}
