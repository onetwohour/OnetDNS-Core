use super::*;

use std::net::Ipv4Addr;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};
use std::time::Duration;

use onetdns_core::poll::Poller;
use onetdns_core::workers::{self, Closures};
use onetdns_core::{FilterVerdict, MutexExt};
use onetdns_proto::{Name, RData, Record, RecordType, ResponseCode};

use crate::alone::Alone;
use crate::cache::key::FlightKey;
use crate::cache::testing::*;
use crate::cache::MAX_LARGE_QUERY_BYTES;
use crate::chain::Chain;
use crate::net::{Cx, LaneNet};
use crate::testing::{over, ruled, Resolver};
use crate::trace::{AnsweredBy, Trace};

#[test]
fn a_query_asked_alone_leaves_its_renewal_to_the_next_wait() {
    let request = query("popular.example");
    let layer = about_to_expire(Upstream::new(new_address), &request);
    let cache = layer.handle().clone();
    let chain = Chain::from(layer);

    let blocking = workers::Pool::new("test-blocking", Closures, usize::MAX);
    let poller = Poller::new().unwrap();
    let net = Rc::new(LaneNet::new(&poller, &blocking));
    let cx = Cx {
        net: &net,
        trace: &Trace::default(),
    };
    let mut asked = Alone::new(&net);
    asked.ask(chain.resolve(&cx, &request));
    let answer = asked.next(None).unwrap().into_response().unwrap();
    assert_eq!(addresses(&answer), [OLD]);
    assert!(asked.next(None).is_none());
    assert!(cache.remaining_secs(&request) > Some(100));
}

#[test]
fn an_overdue_answer_is_waited_for_only_with_patience_and_room() {
    let request = query("popular.example");
    let some_time = Duration::from_secs(5);
    for (patience, room, waits) in [
        (some_time, true, true),
        (some_time, false, false),
        (Duration::ZERO, true, false),
    ] {
        let rules = StaleRules {
            patience: Some(patience),
            ..RULES
        };
        let layer = caching(Upstream::new(no_answer), rules);
        keep_old(&layer, &request, 1);
        let mut renewals = Vec::new();
        let renew = |lead| renewals.push(lead);
        let turn = layer.turn(Now::read(), &Trace::default(), &request, || room, renew);
        match turn {
            ControlFlow::Continue(Turn::Follow(_)) => assert!(waits, "{patience:?} {room}"),
            ControlFlow::Break(ResolveOutcome::Stale(_)) => assert!(!waits, "{patience:?} {room}"),
            _ => panic!("{patience:?} {room}"),
        }
        assert_eq!(renewals.len(), 1);
    }
}

#[test]
fn each_turn_counts_one_lookup_and_whether_it_hit() {
    let request = query("counted.example");
    let layer = caching(Upstream::new(no_answer), RULES);
    let counted = |kept, admit: &dyn Fn()| {
        let trace = Trace::new(kept);
        let admit = || {
            admit();
            true
        };
        let turn = layer.turn(Now::read(), &trace, &request, admit, |_| ());
        let hit = matches!(turn, ControlFlow::Break(_));
        let from_cache = matches!(trace.take_answered_by(), Some(AnsweredBy::Cache));
        assert_eq!(from_cache, kept && hit);
        trace.take_lookups()
    };
    let kept_meanwhile = || {
        let answer = new_address(&request).unwrap();
        keep(&layer, &request, answer, Duration::ZERO);
    };
    assert_eq!(counted(true, &|| ()), (1, 0));
    assert_eq!(counted(true, &kept_meanwhile), (1, 1));
    assert_eq!(counted(true, &|| ()), (1, 1));
    assert_eq!(counted(false, &|| ()), (0, 0));
}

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

struct AnswerWithSoa;

impl Resolver for AnswerWithSoa {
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
            RData::A(Ipv4Addr::new(203, 0, 113, 10)),
        ));
        response.authorities.push(soa("example", 86_400, 86_400));
        Some(response)
    }
}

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
fn cache_miss_response_is_capped_like_the_stored_copy() {
    let layer = over(
        Arc::new(LongTtlAnswer),
        CacheLayer::new(128, 1, 0, 120, 0, 60),
    );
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
    let layer = over(
        Arc::new(ReferralAnswer),
        CacheLayer::new(128, 1, 0, 120, 0, 5),
    );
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
fn cname_to_nodata_uses_negative_ttl_cap_for_proof() {
    let layer = over(
        Arc::new(CnameNodataAnswer),
        CacheLayer::new(128, 1, 0, 120, 0, 5),
    );
    let request = Message::query(11, Name::from_str("alias.example").unwrap(), RecordType::A);

    let response = layer.resolve(&request).expect("CNAME 뒤 NODATA 응답");
    assert_eq!(response.answers[0].rtype, RecordType::CNAME);
    assert_eq!(response.answers[0].ttl, 120);
    assert_eq!(response.authorities[0].rtype, RecordType::SOA);
    assert_eq!(response.authorities[0].ttl, 5);
}

#[test]
fn answer_with_soa_uses_positive_ttl_cap() {
    let layer = over(
        Arc::new(AnswerWithSoa),
        CacheLayer::new(128, 1, 0, 120, 0, 5),
    );
    let request = Message::query(12, Name::from_str("www.example").unwrap(), RecordType::A);

    let response = layer.resolve(&request).expect("SOA가 붙은 응답");
    assert_eq!(response.answers[0].ttl, 120);
    assert_eq!(response.authorities[0].ttl, 120);
}

#[test]
fn concurrent_identical_client_queries_share_one_resolution() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = Arc::new(over(
        Arc::new(SlowAnswer {
            calls: calls.clone(),
        }),
        CacheLayer::new(128, 1, 0, 86400, 0, 60).with_positive_cache(false),
    ));
    let start = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();

    for (id, name) in [(0x1001, "shared.example"), (0x1002, "SHARED.example")] {
        let layer = layer.clone();
        let start = start.clone();
        handles.push(std::thread::spawn(move || {
            let mut request = Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
            request.header.checking_disabled = true;
            start.wait();
            let response = layer.resolve(&request).expect("shared response");
            (request, response)
        }));
    }

    start.wait();
    let exchanges: Vec<(Message, Message)> = handles
        .into_iter()
        .map(|handle| handle.join().expect("client worker"))
        .collect();

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for (request, response) in &exchanges {
        assert_eq!(response.header.id, request.header.id);
        assert_eq!(
            response.questions[0].name, request.questions[0].name,
            "질문은 대소문자까지 요청과 같아야 합니다"
        );
        assert!(
            response.header.recursion_desired && response.header.checking_disabled,
            "RD와 CD는 요청에서 와야 합니다"
        );
        assert_eq!(response.answers.len(), 1);
    }
}

#[test]
fn followers_and_cache_hits_get_the_nameserver_rule_with_the_answer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let slow = SlowAnswer {
        calls: calls.clone(),
    };
    let layer = Arc::new(over(
        ruled(move |request| slow.resolve(request).unwrap()),
        CacheLayer::new(128, 1, 0, 86_400, 0, 60),
    ));
    let query = |id| Message::query(id, Name::from_str("ruled").unwrap(), RecordType::A);
    let start = Arc::new(Barrier::new(3));
    let workers: Vec<_> = [0x2001, 0x2002]
        .into_iter()
        .map(|id| {
            let layer = layer.clone();
            let start = start.clone();
            std::thread::spawn(move || {
                let request = query(id);
                start.wait();
                (id, layer.resolve_outcome(&request))
            })
        })
        .collect();
    start.wait();
    let mut outcomes: Vec<(u16, ResolveOutcome)> = workers
        .into_iter()
        .map(|worker| worker.join().expect("client worker"))
        .collect();
    outcomes.push((0x2003, layer.resolve_outcome(&query(0x2003))));

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    for (id, outcome) in &outcomes {
        assert!(
            matches!(outcome, ResolveOutcome::NsRule(answer, FilterVerdict::Block(_))
                if answer.header.id == *id && answer.answers.len() == 1),
            "질의 {id:#x} 는 자기 ID의 답과 규칙을 함께 받아야 합니다"
        );
    }
    assert!(
        layer.resolve(&query(0x2004)).is_none(),
        "규칙을 적용할 수 없는 호출자는 답을 받으면 안 됩니다"
    );
}

#[test]
fn a_cache_hit_answers_the_request_that_hit_it() {
    let layer = over(
        Arc::new(LongTtlAnswer),
        CacheLayer::new(128, 1, 0, 120, 0, 60),
    );
    let mut first = Message::query(1, Name::from_str("shape.example").unwrap(), RecordType::A);
    first.header.checking_disabled = true;
    layer.resolve(&first).expect("첫 응답");
    let mut second = Message::query(
        0x2222,
        Name::from_str("ShApE.example").unwrap(),
        RecordType::A,
    );
    second.header.checking_disabled = true;

    let hit = layer.resolve(&second).expect("캐시 응답");

    let header = hit.header;
    assert_eq!(header.id, 0x2222);
    assert_eq!(
        hit.questions[0].name, second.questions[0].name,
        "질문은 대소문자까지 요청과 같아야 합니다"
    );
    assert!(header.response && !header.authoritative);
    assert!(
        header.recursion_desired && header.checking_disabled,
        "RD와 CD는 요청에서 와야 합니다"
    );
}

#[test]
fn oversized_or_malformed_cache_keys_bypass_cache() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = over(
        Arc::new(SlowAnswer {
            calls: calls.clone(),
        }),
        CacheLayer::new(128, 1, 0, 86_400, 0, 60),
    );
    let query = |id, option_len: usize| {
        let mut option = 65_001u16.to_be_bytes().to_vec();
        option.extend_from_slice(&(option_len as u16).to_be_bytes());
        option.resize(4 + option_len, 0);
        let mut query = Message::query(id, Name::from_str("large.example").unwrap(), RecordType::A);
        query.additionals.push(Record::new(
            Name::root(),
            0,
            RData::Unknown(RecordType::OPT.0, option),
        ));
        query
    };
    let base = FlightKey::from_request(&query(1, 0))
        .unwrap()
        .as_slice()
        .len();
    let oversized = query(1, MAX_LARGE_QUERY_BYTES - base + 1);
    assert!(layer.resolve(&oversized).is_some());
    assert_eq!(layer.cache.cache.len(), 0);
    assert_eq!(layer.flights.in_flight(), 0);

    let longest = query(2, MAX_LARGE_QUERY_BYTES - base);
    assert_eq!(
        FlightKey::from_request(&longest).unwrap().as_slice().len(),
        MAX_LARGE_QUERY_BYTES
    );
    assert!(layer.resolve(&longest).is_some());
    assert_eq!(
        layer.cache.cache.len(),
        1,
        "서버가 쓰는 가장 긴 질의의 키를 캐시하지 않았습니다"
    );

    let mut malformed = Message::query(3, Name::from_str("bad.example").unwrap(), RecordType::A);
    malformed.header.rcode = 0x1000;
    assert!(FlightKey::from_request(&malformed).is_none());
    assert!(layer.resolve(&malformed).is_none());
    assert_eq!((layer.cache.cache.len(), layer.flights.in_flight()), (1, 0));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn non_query_envelopes_bypass_cache_state() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = over(
        Arc::new(SlowAnswer {
            calls: calls.clone(),
        }),
        CacheLayer::new(128, 1, 0, 86_400, 0, 60),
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
    assert_eq!(layer.cache.cache.len(), 0);
    assert_eq!(layer.flights.in_flight(), 0);
}

#[test]
fn transient_failure_cache_returns_servfail_instead_of_silence() {
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = over(
        Arc::new(AlwaysFails {
            calls: calls.clone(),
        }),
        CacheLayer::new(128, 1, 0, 86400, 0, 60).with_positive_cache(false),
    );
    let request = Message::query(7, Name::from_str("failure.test").unwrap(), RecordType::A);

    assert!(
        matches!(
            layer.resolve_outcome(&request),
            ResolveOutcome::Failure(ResolveFailure::TransportExhausted)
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
fn a_failure_for_want_of_a_socket_is_not_remembered() {
    let layer = CacheLayer::new(128, 1, 0, 86400, 0, 60);
    let handle = layer.handle();
    let request = Message::query(7, Name::from_str("busy.test").unwrap(), RecordType::A);
    for failure in [ResolveFailure::Busy, ResolveFailure::Full] {
        let failed = ResolveOutcome::Failure(failure);
        handle.keep(handle.epoch(), &request, failed);
        assert!(
            !handle.remembers_failure(&request),
            "소켓이 없어 실패한 질문을 실패로 기억했습니다: {failure:?}"
        );
    }
    let failed = ResolveOutcome::Failure(ResolveFailure::TransportExhausted);
    handle.keep(handle.epoch(), &request, failed);
    assert!(handle.remembers_failure(&request), "대조군이 무효입니다");
}

#[test]
fn a_query_during_a_refresh_waits_for_its_answer() {
    let calls = Arc::new(AtomicUsize::new(0));
    let slow = SlowAnswer {
        calls: calls.clone(),
    };
    let layer = over(Arc::new(slow), CacheLayer::new(64, 1, 0, 86_400, 0, 60));
    let request = Message::query(9, Name::from_str("ahead.test").unwrap(), RecordType::A);

    std::thread::scope(|scope| {
        let renewal = scope.spawn(|| layer.renew(&request));
        onetdns_core::test_time::wait_until(
            "갱신이 업스트림에 묻지 않았습니다",
            || calls.load(Ordering::SeqCst) == 1,
        );
        assert_eq!(layer.resolve(&request).unwrap().answers.len(), 1);
        renewal.join().unwrap();
    });
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "갱신하는 이름을 질의가 따로 물었습니다"
    );
}

struct Gated(Mutex<std::sync::mpsc::Receiver<()>>);

impl Resolver for Gated {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.0.lock_recover().recv().ok()?;
        LongTtlAnswer.resolve(request)
    }
}

#[test]
fn a_follower_waits_as_long_as_its_leader() {
    let (open, gate) = std::sync::mpsc::channel();
    let layer = over(
        Arc::new(Gated(Mutex::new(gate))),
        CacheLayer::new(64, 1, 0, 86_400, 0, 60),
    );
    let request = Message::query(9, Name::from_str("slow.test").unwrap(), RecordType::A);

    std::thread::scope(|scope| {
        let leader = scope.spawn(|| layer.resolve(&request));
        onetdns_core::test_time::wait_until(
            "리더가 업스트림에 묻지 않았습니다",
            || layer.flights.in_flight() == 1,
        );
        let follower = scope.spawn(|| layer.resolve(&request));
        onetdns_core::test_time::wait_until(
            "같은 질의가 리더를 기다리지 않았습니다",
            || layer.flights.is_followed(|_| true),
        );
        std::thread::sleep(Duration::from_millis(300));
        open.send(()).unwrap();
        drop(open);
        let answer = follower.join().unwrap().unwrap();
        assert_eq!(
            answer.header.rcode,
            ResponseCode::NoError.0,
            "리더가 답하기 전에 기다리던 질의를 SERVFAIL 로 끝냈습니다"
        );
        assert_eq!(answer.answers.len(), 1);
        assert!(leader.join().unwrap().is_some());
    });
}

struct RecoversAfterFirst(AtomicUsize);

impl Resolver for RecoversAfterFirst {
    fn resolve(&self, request: &Message) -> Option<Message> {
        let first = self.0.fetch_add(1, Ordering::SeqCst) == 0;
        (!first).then(|| LongTtlAnswer.resolve(request))?
    }
}

#[test]
fn a_refresh_forgets_the_failure_before_it_and_remembers_none() {
    let layer = over(
        Arc::new(RecoversAfterFirst(AtomicUsize::new(0))),
        CacheLayer::new(64, 1, 0, 86_400, 0, 60),
    );
    let handle = layer.handle().clone();
    let request = Message::query(9, Name::from_str("back.test").unwrap(), RecordType::A);

    assert!(layer.resolve(&request).is_none());
    assert!(
        handle.remembers_failure(&request),
        "대조군이 무효입니다: 질의의 실패를 기억하지 않았습니다"
    );
    layer.renew(&request);
    assert!(
        !handle.remembers_failure(&request),
        "새 답이 만료되면 복구 이전의 SERVFAIL 이 다시 나갑니다"
    );

    let failing = over(
        Arc::new(AlwaysFails {
            calls: Arc::default(),
        }),
        CacheLayer::new(64, 1, 0, 86_400, 0, 60),
    );
    keep(
        &failing,
        &request,
        address(&request, 300, NEW),
        Duration::ZERO,
    );
    failing.renew(&request);
    assert!(
        !failing.handle().remembers_failure(&request),
        "만료 전 갱신의 실패를 기억하면 만료 뒤의 질의가 다시 묻지 않습니다"
    );
}

#[test]
fn failure_guard_keeps_successful_answer_ttls() {
    let layer = over(
        Arc::new(LongTtlAnswer),
        CacheLayer::new(64, 1, 0, 1, 0, 1).with_positive_cache(false),
    );
    let request = Message::query(
        11,
        Name::from_str("stub.long.example").unwrap(),
        RecordType::A,
    );
    let response = layer.resolve(&request).expect("답");
    assert_eq!(response.answers[0].ttl, 86_400);
}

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
fn a_failure_in_flight_across_a_clear_is_not_remembered() {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let upstream = Arc::new(HeldFailure {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(release_rx),
        calls: AtomicUsize::new(0),
    });
    let layer = Arc::new(over(
        upstream.clone(),
        CacheLayer::new(64, 1, 0, 86_400, 0, 60),
    ));
    let handle = layer.handle().clone();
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
