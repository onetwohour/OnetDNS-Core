use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};
use std::time::Duration;

use onetdns_core::MutexExt;
use onetdns_proto::{Name, RData, Record, RecordType};

use crate::cache::testing::{rec, soa};
use crate::cache::{FlightKey, MAX_CACHED_REQUEST_WIRE};

struct AlwaysFails {
    calls: Arc<AtomicUsize>,
}

impl Resolver for AlwaysFails {
    fn resolve(&self, _request: &Message) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        None
    }
}

struct SlowAnswer {
    calls: Arc<AtomicUsize>,
}

impl Resolver for SlowAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(150));
        let question = request.questions.first()?.clone();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.recursion_available = true;
        response.questions = request.questions.clone();
        response.answers.push(Record::new(
            question.name,
            60,
            RData::A(Ipv4Addr::new(203, 0, 113, 10)),
        ));
        Some(response)
    }
}

/// Answers at once with TTLs far above any configured cap.
struct LongTtlAnswer;

impl Resolver for LongTtlAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let question = request.questions.first()?.clone();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.recursion_available = true;
        response.questions = request.questions.clone();
        response.answers.push(Record::new(
            question.name.clone(),
            86_400,
            RData::A(Ipv4Addr::new(203, 0, 113, 10)),
        ));
        response.authorities.push(rec("ns.long.example", 86_400));
        response.additionals.push(rec("glue.long.example", 86_400));
        Some(response)
    }
}

/// Empty answer section that is not negative.
struct ReferralAnswer;

impl Resolver for ReferralAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let zone = Name::from_str("example").unwrap();
        let nameserver = Name::from_str("ns1.example").unwrap();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.recursion_available = true;
        response.questions = request.questions.clone();
        response
            .authorities
            .push(Record::new(zone, 86_400, RData::Ns(nameserver.clone())));
        response.additionals.push(Record::new(
            nameserver,
            86_400,
            RData::A(Ipv4Addr::new(192, 0, 2, 53)),
        ));
        Some(response)
    }
}

/// NODATA after a CNAME, with the SOA that proves it.
struct CnameNodataAnswer;

impl Resolver for CnameNodataAnswer {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let question = request.questions.first()?;
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.recursion_available = true;
        response.questions = request.questions.clone();
        response.answers.push(Record::new(
            question.name.clone(),
            86_400,
            RData::Cname(Name::from_str("target.example").unwrap()),
        ));
        response.authorities.push(soa("example", 86_400, 86_400));
        Some(response)
    }
}

#[test]
/// A miss sends the upstream response as is; capping only the stored copy would give the first
/// client a longer TTL than later ones, and that client is often a downstream cache.
fn cache_miss_response_is_capped_like_the_stored_copy() {
    let layer = CacheLayer::new(Arc::new(LongTtlAnswer), 128, 1, 0, 120, 0, 60);
    let request = Message::query(9, Name::from_str("long.example").unwrap(), RecordType::A);

    let miss = layer.resolve(&request).expect("첫 응답");
    assert!(
        miss.answers.iter().all(|record| record.ttl <= 120),
        "미스 응답의 answer 수명이 상한을 넘었습니다: {:?}",
        miss.answers.iter().map(|r| r.ttl).collect::<Vec<_>>()
    );
    assert!(
        miss.authorities
            .iter()
            .chain(miss.additionals.iter())
            .all(|record| record.ttl <= 120),
        "미스 응답의 authority/additional 수명이 상한을 넘었습니다"
    );

    let hit = layer.resolve(&request).expect("두 번째 응답");
    assert!(
        hit.answers.iter().all(|record| record.ttl <= 120),
        "히트 응답의 수명이 상한을 넘었습니다"
    );
}

#[test]
fn referral_uses_positive_ttl_cap_instead_of_negative_cap() {
    let layer = CacheLayer::new(Arc::new(ReferralAnswer), 128, 1, 0, 120, 0, 5);
    let request = Message::query(
        10,
        Name::from_str("www.delegated.example").unwrap(),
        RecordType::A,
    );

    let response = layer.resolve(&request).expect("위임 응답");
    assert!(response.answers.is_empty());
    assert_eq!(response.authorities[0].rtype, RecordType::NS);
    assert_eq!(response.authorities[0].ttl, 120);
    assert_eq!(response.additionals[0].ttl, 120);
}

#[test]
/// Chosen by negative meaning, not by whether the answer section is empty.
fn cname_to_nodata_uses_negative_ttl_cap_for_proof() {
    let layer = CacheLayer::new(Arc::new(CnameNodataAnswer), 128, 1, 0, 120, 0, 5);
    let request = Message::query(11, Name::from_str("alias.example").unwrap(), RecordType::A);

    let response = layer.resolve(&request).expect("CNAME 뒤 NODATA 응답");
    assert_eq!(response.answers[0].rtype, RecordType::CNAME);
    assert_eq!(response.answers[0].ttl, 120);
    assert_eq!(response.authorities[0].rtype, RecordType::SOA);
    assert_eq!(response.authorities[0].ttl, 5);
}

#[test]
fn concurrent_identical_client_queries_share_one_resolution() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = Arc::new(
        CacheLayer::new(
            Arc::new(SlowAnswer {
                calls: calls.clone(),
            }),
            128,
            1,
            0,
            86400,
            0,
            60,
        )
        .with_positive_cache(false),
    );
    let start = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();

    for id in [0x1001, 0x1002] {
        let layer = layer.clone();
        let start = start.clone();
        handles.push(std::thread::spawn(move || {
            let request =
                Message::query(id, Name::from_str("shared.example").unwrap(), RecordType::A);
            start.wait();
            layer.resolve(&request).expect("shared response")
        }));
    }

    start.wait();
    let responses: Vec<Message> = handles
        .into_iter()
        .map(|handle| handle.join().expect("client worker"))
        .collect();

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(responses[0].header.id, 0x1001);
    assert_eq!(responses[1].header.id, 0x1002);
    assert_eq!(responses[0].answers.len(), 1);
    assert_eq!(responses[1].answers.len(), 1);
}

#[test]
/// Waiting on itself would deadlock.
fn same_thread_leader_flight_is_bypassed_not_joined() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = CacheLayer::new(
        Arc::new(SlowAnswer {
            calls: calls.clone(),
        }),
        128,
        1,
        0,
        86_400,
        0,
        60,
    )
    .with_positive_cache(false);

    let request = Message::query(7, Name::from_str("nest.example").unwrap(), RecordType::A);
    let key = layer
        .flights
        .hashed(FlightKey::from_request(&request).unwrap());

    let leader_flight = Arc::new(ClientFlight::new());
    layer.flights.lock_for(&key).map.insert(key, leader_flight);

    let response = layer.resolve(&request).expect("bypassed resolution");
    assert_eq!(response.answers.len(), 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn oversized_or_malformed_cache_keys_bypass_cache_but_still_resolve() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = CacheLayer::new(
        Arc::new(SlowAnswer {
            calls: calls.clone(),
        }),
        128,
        1,
        0,
        86_400,
        0,
        60,
    );
    let mut oversized = Message::query(1, Name::from_str("large.example").unwrap(), RecordType::A);
    oversized.additionals.push(Record::new(
        Name::root(),
        0,
        RData::Unknown(65_000, vec![0; MAX_CACHED_REQUEST_WIRE + 1]),
    ));
    assert!(layer.resolve(&oversized).is_some());
    assert_eq!(layer.cache.len(), 0);
    assert!(layer.flights.each().all(|flights| flights.map.is_empty()));

    let mut malformed = Message::query(2, Name::from_str("bad.example").unwrap(), RecordType::A);
    malformed.header.rcode = 0x1000;
    assert!(FlightKey::from_request(&malformed).is_none());
    assert!(layer.resolve(&malformed).is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn non_query_envelopes_bypass_cache_state() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = CacheLayer::new(
        Arc::new(SlowAnswer {
            calls: calls.clone(),
        }),
        128,
        1,
        0,
        86_400,
        0,
        60,
    );
    let mut request = Message::query(
        1,
        Name::from_str("envelope.example").unwrap(),
        RecordType::A,
    );
    request.answers.push(rec("injected.example", 60));

    assert!(FlightKey::from_request(&request).is_none());
    assert!(layer.resolve(&request).is_some());
    assert!(layer.resolve(&request).is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(layer.cache.len(), 0);
    assert!(layer.flights.each().all(|flights| flights.map.is_empty()));
}

#[test]
fn client_singleflight_table_is_bounded_and_overflow_bypasses_it() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = CacheLayer::new(
        Arc::new(SlowAnswer {
            calls: calls.clone(),
        }),
        128,
        1,
        0,
        86_400,
        0,
        60,
    )
    .with_positive_cache(false);
    let mut index = 0usize;
    for mut flights in layer.flights.each() {
        while flights.map.len() < flights.cap {
            flights.map.insert(
                layer
                    .flights
                    .hashed(FlightKey::from_normalized_bytes(Box::new(
                        index.to_be_bytes(),
                    ))),
                Arc::new(ClientFlight::new()),
            );
            index += 1;
        }
    }

    let request = Message::query(
        7,
        Name::from_str("overflow.example").unwrap(),
        RecordType::A,
    );
    assert!(layer.resolve(&request).is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        layer
            .flights
            .each()
            .map(|flights| flights.map.len())
            .sum::<usize>(),
        MAX_CLIENT_FLIGHTS
    );
}

#[test]
/// Silence would leave the client waiting until its deadline.
fn transient_failure_cache_returns_servfail_instead_of_silence() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = CacheLayer::new(
        Arc::new(AlwaysFails {
            calls: calls.clone(),
        }),
        128,
        1,
        0,
        86400,
        0,
        60,
    )
    .with_positive_cache(false);
    let request = Message::query(7, Name::from_str("failure.test").unwrap(), RecordType::A);

    assert!(
        matches!(
            layer.resolve_outcome(&request),
            ResolveOutcome::Failure(ResolveFailure::Permanent(None))
        ),
        "실패 종류가 상위로 전달돼야 한다"
    );

    let second = layer.resolve(&request).expect("캐시된 SERVFAIL 응답");
    assert_eq!(second.header.rcode, ResponseCode::ServFail.0);
    assert_eq!(calls.load(Ordering::Relaxed), 1, "실패도 한 번만 조회한다");

    let mut checking_disabled = request.clone();
    checking_disabled.header.checking_disabled = true;
    assert!(
        matches!(
            layer.resolve_outcome(&checking_disabled),
            ResolveOutcome::Failure(_)
        ),
        "CD별로 실패 캐시가 분리된다"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[test]
/// Stub zones go through this layer; capping to its own limit would make every stub zone answer
/// a 1-second one that barely stays in downstream caches.
fn failure_guard_keeps_successful_answer_ttls() {
    let layer = CacheLayer::failure_guard(Arc::new(LongTtlAnswer), 64);
    let request = Message::query(
        11,
        Name::from_str("stub.long.example").unwrap(),
        RecordType::A,
    );
    let response = layer.resolve(&request).expect("답");
    assert_eq!(response.answers[0].ttl, 86_400);
}

/// Holds the first query until released, and fails every query.
struct HeldFailure {
    entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
    calls: AtomicUsize,
}

impl Resolver for HeldFailure {
    fn resolve(&self, _request: &Message) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let entered = self.entered.lock_recover().take();
        if let Some(entered) = entered {
            entered.send(()).unwrap();
            self.release.lock_recover().recv().unwrap();
        }
        None
    }
}

#[test]
/// Remembering it would answer SERVFAIL for that name for the whole period after the clear;
/// when the clear came from enabling a local-only category, a name meant to be answered without
/// upstream would stay failed.
fn a_failure_in_flight_across_a_clear_is_not_remembered() {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let upstream = Arc::new(HeldFailure {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(release_rx),
        calls: AtomicUsize::new(0),
    });
    let layer = Arc::new(CacheLayer::new(upstream.clone(), 64, 1, 0, 86_400, 0, 60));
    let handle = layer.handle();
    let request = Message::query(
        3,
        Name::from_str("held.failure.test").unwrap(),
        RecordType::A,
    );
    let in_flight = {
        let layer = layer.clone();
        let request = request.clone();
        std::thread::spawn(move || layer.resolve(&request))
    };

    entered_rx.recv().unwrap();
    handle.clear();
    release_tx.send(()).unwrap();
    assert!(in_flight.join().unwrap().is_none());

    assert!(layer.resolve(&request).is_none());
    assert_eq!(
        upstream.calls.load(Ordering::SeqCst),
        2,
        "비운 뒤에 도착한 실패가 기억돼 다시 묻지 않았습니다"
    );
}
