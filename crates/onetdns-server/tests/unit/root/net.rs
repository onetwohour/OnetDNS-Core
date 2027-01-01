use super::*;

use std::net::SocketAddr;
use std::sync::mpsc;

use onetdns_core::places::Pool as Rooms;
use onetdns_core::poll::Poller;
use onetdns_core::quota::EXCHANGE_BYTES;
use onetdns_core::test_sockets::udp_server;
use onetdns_forward::{Forwarder, Strategy};
use onetdns_proto::{Name, RData, Record, RecordType, ResponseCode};
use onetdns_resolver::backend::Base;
use onetdns_resolver::cache::redis::testing::{Behavior, FakeRedis};
use onetdns_resolver::cache::testing::{about_to_expire, address, Upstream as Answering, NEW};
use onetdns_resolver::cache::CacheLayer;
use onetdns_resolver::chain::{Backend, Chain, StubLayer};
use onetdns_resolver::layers::{
    testing as layers, FallbackLayer, NameRateLimitLayer, Route, SplitRoutes,
};
use onetdns_resolver::testing::{local_recursor, over, split_over, validation, Resolver};
use onetdns_runtime::{LaneDisposition, RequestCtx, Transport};

use crate::testing::*;
use crate::NativeServer;

static NONE_LEFT: Rooms = Rooms::new(|| 0);

fn bases() -> [Base; 2] {
    let authority = spawn_parity_authority();
    let recursor = local_recursor(authority, Duration::from_secs(2));
    [
        Base::Recurse(recursion(recursor, None)),
        forwarding_to(authority),
    ]
}

fn dns64_over(chain: impl Into<Chain>) -> NativeServer {
    let server = server_over("", chain);
    update_features(&server, |features| {
        features.dns64_prefix = Some([0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    });
    server
}

#[test]
fn what_a_reactor_lost_is_asked_once_more() {
    let poller = Poller::new().unwrap();
    for base in bases() {
        let server = server_over("", base);
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Submitted);
        lane.net.lose_reactors();
        lane.finish();
        assert_eq!(lane.submit(&q("ok2.")), LaneDisposition::Submitted);
        lane.net.lose_reactors();
        lane.run_until(|_| true);
        lane.net.lose_reactors();
        lane.finish();
        let sent = lane.out.sent.iter().map(|answer| answer.header.rcode);
        let sent: Vec<_> = sent.collect();
        assert_eq!(sent, [ResponseCode::NoError.0, ResponseCode::ServFail.0]);
    }
}

#[test]
fn a_query_taken_after_the_advance_is_not_left_waiting() {
    let poller = Poller::new().unwrap();
    let silent = onetdns_core::udp::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let broadcast = SocketAddr::from(([255; 4], 53));
    for upstream in [broadcast, silent.local_addr().unwrap()] {
        let server = server_over("", forwarding_to(upstream));
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Submitted);
        let wake = lane
            .lane
            .next_wake()
            .expect("깨어날 때를 알리지 않았습니다");
        assert!(wake <= Instant::now(), "맡은 질의를 두고 기다립니다");
        lane.run_until(|_| true);
        let wake = lane.lane.next_wake();
        assert!(
            wake.is_none_or(|at| at > Instant::now()),
            "쉬지 않고 돕니다"
        );
        assert_eq!(wake.is_some(), upstream != broadcast);
    }
}

fn unreachable_with(fallback: Forwarder) -> NativeServer {
    let broadcast = SocketAddr::from(([255; 4], 53));
    let fallback = FallbackLayer::new(Base::from(fallback));
    server_over("", over(forwarding_to(broadcast), fallback))
}

#[test]
fn what_fails_at_once_is_known_in_the_same_round() {
    let broadcast = SocketAddr::from(([255; 4], 53));
    let server = unreachable_with(Forwarder::new(vec![broadcast], Duration::from_secs(1)));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Submitted);
    lane.run_until(|_| true);
    assert_eq!(lane.out.sent.len(), 1);
    assert_eq!(lane.out.sent[0].header.rcode, ResponseCode::ServFail.0);
}

#[test]
fn a_fallback_takes_room_for_all_it_asks() {
    let upstreams = vec![spawn_parity_authority(), spawn_parity_authority()];
    let fallback = Forwarder::new(upstreams, Duration::from_secs(1));
    let server = unreachable_with(fallback.with_strategy(Strategy::Parallel));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Submitted);
    lane.run_until(|_| true);
    assert_eq!(lane.net.held(), 2);
    lane.finish();
    assert_eq!(lane.net.held(), 0);
    assert_eq!(lane.out.sent[0].answers.len(), 1);
}

#[test]
fn a_lane_wakes_for_an_upstream_that_never_answers() {
    let poller = Poller::new().unwrap();
    for base in bases() {
        let server = server_over("", base);
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(lane.submit(&q("dead.")), LaneDisposition::Submitted);
        lane.run_until(|_| true);
        let timeout = Instant::now() + Duration::from_secs(2);
        assert!(lane.lane.next_wake().is_some_and(|wake| wake <= timeout));
    }
}

#[test]
fn a_long_query_keeps_no_more_than_the_room_it_took() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let base = Forwarder::new(vec![silent.local_addr().unwrap()], Duration::from_secs(1));
    let key = onetdns_dnssec::tsig::TsigKey::new(Name::from_str("k").unwrap(), vec![7; 32]);
    let key = key.unwrap();
    let server = server_over("", Base::from(base)).with_tsig(vec![key.clone()], false);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut long = q("long.example");
    let root = Record::new(Name::root(), 0, RData::A([0; 4].into()));
    long.answers = vec![root.clone(); 1_000];
    long.authorities = long.answers.clone();
    long.additionals = vec![root; 1_900];
    let mut signed = long.clone();
    signed.question.as_mut().unwrap().name = Name::from_str("signed.example").unwrap();
    let now = onetdns_core::unix_now();
    onetdns_dnssec::tsig::sign_message(&mut signed, &key, now, None).unwrap();
    let tcp = RequestCtx {
        transport: Transport::Do53Tcp,
        ..ctx()
    };
    assert_eq!(lane.submit(&q("first.example")), LaneDisposition::Submitted);
    let mut rooms = lane.net.held();
    for (request, keeps_all) in [(long, false), (signed, true)] {
        let packet = request.try_encode().unwrap();
        assert!(packet.len() > 58_000);
        let kept = onetdns_core::test_alloc::kept(|| {
            let submitted = lane.submit_packet(&packet, &tcp);
            assert_eq!(submitted, LaneDisposition::Submitted);
        });
        let taken = lane.net.held() - rooms;
        rooms += taken;
        assert_eq!((kept > packet.len(), taken > 1), (keeps_all, keeps_all));
        assert!(kept < (taken + 1) * EXCHANGE_BYTES, "{kept} / {taken}");
    }
}

#[test]
fn a_query_that_waited_renews_the_answer_it_then_meets() {
    fn say(request: &Message) -> Option<Message> {
        let mut answer = address(request, 300, NEW);
        if request.asked().qtype == RecordType::AAAA {
            answer.answers.clear();
        }
        Some(answer)
    }
    let request = q("popular.example");
    let layer = about_to_expire(Answering::new(say), &request);
    let cache = layer.handle().clone();
    let server = dns64_over(layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut both = request.clone();
    both.question.as_mut().unwrap().qtype = RecordType::AAAA;
    assert_eq!(lane.submit(&both), LaneDisposition::Submitted);
    lane.run_until(|_| cache.remaining_secs(&request) > Some(100));
}

#[test]
fn a_renewal_that_ends_at_once_gives_its_room_back() {
    let request = q("popular.example");
    let no_upstream = Forwarder::new(vec![], Duration::from_secs(1));
    let layer = about_to_expire(no_upstream, &request);
    let cache = layer.handle().clone();
    let due = cache.due(&request);
    let server = server_over("", layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert!(cache.due(&request) > due);
    assert_eq!(lane.net.held(), 0);
}

#[test]
fn a_query_that_waited_is_never_refused() {
    let poller = Poller::new().unwrap();
    for base in bases() {
        let server = dns64_over(base);
        let mut lane = TestLane::new(&server, &poller);
        let request = Message::query(9, Name::from_str("nodata.").unwrap(), RecordType::AAAA);
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
        lane.net.limit_to(&NONE_LEFT);
        lane.finish();
        assert_eq!((lane.out.sent.len(), lane.out.silent), (1, 0));
        assert_eq!(lane.out.sent[0].header.rcode, ResponseCode::NoError.0);
        assert_eq!(lane.net.held(), 0);
    }
}

#[cfg(unix)]
#[test]
fn a_query_without_a_socket_waits_for_one_until_its_time_is_up() {
    onetdns_core::test_process::run_alone("tests::net::waits_for_a_socket");
}

#[cfg(unix)]
#[test]
fn waits_for_a_socket() {
    if !onetdns_core::test_process::in_child() {
        return;
    }
    onetdns_core::test_sockets::lower_descriptor_limit();
    let poller = Poller::new().unwrap();
    for base in bases() {
        let server = dns64_over(base);
        let mut lane = TestLane::new(&server, &poller);
        let taken = short_of_a_second_socket(&mut lane);
        assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Full);
        let soon = Instant::now() + Duration::from_millis(100);
        lane.run_until(|_| Instant::now() > soon);
        assert!(lane.out.sent.is_empty(), "자리를 기다리지 않고 답했습니다");
        drop(taken);
        assert_eq!(answer_of_the_waiting(&mut lane).answers.len(), 1);
        let asked = lane.net.recursions();
        assert!(
            asked.iter().all(|asked| *asked == 1),
            "물러난 것까지 셌습니다"
        );
    }

    let authority = spawn_parity_authority();
    let within = |millis| {
        Base::from(Forwarder::new(
            vec![authority],
            Duration::from_millis(millis),
        ))
    };
    let server = dns64_over(within(5_000));
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("dead.")), LaneDisposition::Submitted);
    update_features(&server, |features| {
        features.chains = Arc::new(within(300).into());
    });
    let taken = short_of_a_second_socket(&mut lane);
    let answer = answer_of_the_waiting(&mut lane);
    assert_eq!(answer.header.rcode, ResponseCode::NoError.0);
    assert!(answer.answers.is_empty(), "자리 없이 물었습니다");
    drop(taken);
}

#[cfg(unix)]
const WAITING: u16 = 9;

#[cfg(unix)]
fn short_of_a_second_socket(lane: &mut TestLane<'_>) -> impl Sized {
    lane.submit(&q("dead."));
    let name = Name::from_str("v4only.").unwrap();
    let request = Message::query(WAITING, name, RecordType::AAAA);
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    onetdns_core::test_sockets::every_upstream_place()
}

#[cfg(unix)]
fn answer_of_the_waiting(lane: &mut TestLane<'_>) -> Message {
    let waiting = |answer: &&Message| answer.header.id == WAITING;
    lane.run_until(|lane| lane.out.sent.iter().any(|answer| waiting(&answer)));
    lane.out.sent.iter().find(waiting).unwrap().clone()
}

fn gated() -> (NativeServer, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
    let (asked, was_asked) = mpsc::sync_channel(4);
    let (opened, open) = mpsc::sync_channel(4);
    let upstream = udp_server(([127, 0, 0, 1], 0), move |request| {
        asked.send(()).unwrap();
        open.recv_timeout(Duration::from_secs(5)).ok()?;
        FixedAnswer.resolve(request)
    });
    let layer = CacheLayer::new(64, 1, 0, 86_400, 0, 86_400);
    let chain = over(forwarding_to(upstream), layer);
    (server_over("", chain), was_asked, opened)
}

#[test]
fn a_lane_sleeps_until_the_flight_of_another_thread_lands() {
    let (server, was_asked, opened) = gated();
    let poller = Poller::new().unwrap();
    std::thread::scope(|scope| {
        let caller = scope.spawn(|| server.handle(&q("ok.example"), &ctx()));
        was_asked.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut lane = TestLane::new(&server, &poller);
        let mut request = q("OK.example");
        request.header.id = 7;
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
        lane.run_until(|_| true);
        assert!(lane.out.sent.is_empty());
        assert_eq!(lane.lane.next_wake(), None, "답이 오지 않았는데 깨어납니다");
        opened.send(()).unwrap();
        lane.finish();
        let [answer] = lane.out.sent.as_slice() else {
            panic!("레인이 답하지 않았습니다");
        };
        assert_eq!(answer.header.id, 7);
        assert_eq!(answer.asked().name.to_string(), "OK.example.");
        assert_eq!(answer.answers.len(), 1);
        let blocking = caller.join().unwrap().unwrap();
        assert_eq!(blocking.answers.len(), 1);
    });
    assert!(
        was_asked.try_recv().is_err(),
        "같은 질의를 두 번 물었습니다"
    );
}

#[test]
fn a_blocking_caller_gets_the_answer_a_lane_waits_for() {
    let (server, was_asked, opened) = gated();
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("ok.example")), LaneDisposition::Submitted);
    was_asked.recv_timeout(Duration::from_secs(5)).unwrap();
    std::thread::scope(|scope| {
        let caller = scope.spawn(|| server.handle(&q("ok.example"), &ctx()));
        onetdns_core::test_time::wait_until("부르는 쪽의 합류", || {
            server.features.load().chains.default_chain().followed()
        });
        opened.send(()).unwrap();
        lane.finish();
        let blocking = caller.join().unwrap().unwrap();
        assert_eq!(blocking.answers.len(), 1);
        assert_eq!(lane.out.sent[0].answers.len(), 1);
    });
    assert!(
        was_asked.try_recv().is_err(),
        "같은 질의를 두 번 물었습니다"
    );
}

#[test]
fn an_empty_lane_lets_go_of_what_a_burst_took() {
    let server = server_over("", bases()[1].clone());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    for i in 0..64 {
        let request = q(&format!("burst{i}."));
        assert_eq!(lane.submit(&request), LaneDisposition::Submitted, "{i}");
    }
    lane.finish();
    assert_eq!(lane.submit(&q("after.")), LaneDisposition::Submitted);
    lane.finish();
    assert!(lane.net.is_empty());
}

#[test]
fn a_lane_asks_from_every_layer_that_asks() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let silent = silent.local_addr().unwrap();
    let authority = spawn_parity_authority();
    let quiet = || Base::from(Forwarder::new(vec![silent], Duration::from_millis(100)));
    let answers = || forwarding_to(authority);
    let split = |to: Route| {
        let [forward, recursor] = match to {
            Route::Forward => [answers(), quiet()],
            Route::Recurse => [quiet(), answers()],
        };
        split_over(SplitRoutes::new(to, &[], &[]).unwrap(), forward, recursor)
    };
    let zone = ("ok".to_string(), Backend::One(answers()).into());
    let stub = StubLayer::new(vec![zone]).unwrap();
    for (layer, chain) in [
        (
            "fallback",
            over(quiet(), FallbackLayer::new(answers())).into(),
        ),
        ("stubs", over(quiet(), stub).into()),
        ("forward", split(Route::Forward)),
        ("recurse", split(Route::Recurse)),
        ("validation", over(answers(), validation()).into()),
    ] {
        let server = server_over("", chain);
        let poller = Poller::new().unwrap();
        let mut lane = TestLane::new(&server, &poller);
        assert_eq!(
            lane.submit(&q("ok.")),
            LaneDisposition::Submitted,
            "{layer}"
        );
        lane.finish();
        let answer = &lane.out.sent[0];
        let address = RData::A(Ipv4Addr::new(192, 0, 2, 1));
        assert!(
            matches!(&answer.answers[..], [record] if record.rdata == address),
            "{layer}: {answer:?}"
        );
    }
}

#[test]
fn a_query_that_found_no_room_does_not_count_against_its_name() {
    static PLENTY: Rooms = Rooms::new(|| 64);
    let limited = over(
        forwarding_to(spawn_parity_authority()),
        NameRateLimitLayer::new(1, 2),
    );
    let server = server_over("", limited);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&q("nodata.")), LaneDisposition::Submitted);
    for _ in 0..3 {
        lane.net.limit_to(&NONE_LEFT);
        assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Full);
    }
    lane.net.limit_to(&PLENTY);
    assert_eq!(lane.submit(&q("ok.")), LaneDisposition::Submitted);
    lane.finish();
    let rcodes = lane.out.sent.iter().map(|answer| answer.header.rcode);
    assert!(rcodes.eq([ResponseCode::NoError.0; 2]));
}

#[test]
fn a_lane_answers_from_the_shared_cache() {
    let fake = FakeRedis::start(Behavior::default());
    let shared = || layers::cachedb(fake.addr, layers::SECRET, "ctx", None);
    let request = layers::query("shared.example", RecordType::A);
    let inner = layers::Mock::new(60, 0);
    let writer = over(inner.clone(), shared());
    assert!(writer.resolve(&request).is_some());
    writer.wait_for_writes();

    let server = server_over("", over(inner.clone(), shared()));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&request), LaneDisposition::Submitted);
    lane.finish();
    assert_eq!(
        layers::first_a(&lane.out.sent[0]),
        Ipv4Addr::new(60, 60, 60, 60)
    );
    assert_eq!(inner.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn a_full_lane_does_not_ask_the_shared_cache() {
    let server = server_over("", layers::offline("ctx"));
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    lane.net.limit_to(&NONE_LEFT);
    let mut submit = |name| lane.submit(&layers::query(name, RecordType::A));
    assert_eq!(submit("one.example"), LaneDisposition::Submitted);
    assert_eq!(submit("two.example"), LaneDisposition::Full);
    lane.finish();
}
