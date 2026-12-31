use super::*;
use crate::native::{Alone, NativeServer};
use std::net::SocketAddr;
use std::sync::mpsc;

use onetdns_core::upstream::Pool as Rooms;
use onetdns_forward::{Strategy, Upstream};
use onetdns_proto::{Name, RData, Record, RecordType, ResponseCode};
use onetdns_recurse::Recursor;
use onetdns_runtime::{LaneDisposition, RequestCtx, Transport};

use crate::resolver::layers::FallbackLayer;

use crate::cache::testing::{about_to_expire, address, new_address, Upstream as Answering, NEW};
use crate::cache::CacheLayer;
use crate::native::testing::*;
use crate::resolver::chain::Chain;
use crate::resolver::testing::over;

static NONE_LEFT: Rooms = Rooms::new(|| 0);

impl LaneNet<'_> {
    pub(crate) fn limit_to(&self, pool: &'static Rooms) {
        self.state.borrow_mut().room = Room::of(pool);
    }

    pub(in crate::native) fn recursions(&self) -> usize {
        self.state.borrow().recursing.len()
    }

    fn lose_reactors(&self) {
        self.state.borrow_mut().waits.lose_all();
    }
}

fn bases() -> [Base; 2] {
    let authority = spawn_parity_authority();
    let recursor = Recursor::new(vec![authority], Duration::from_secs(2))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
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
fn only_an_upstream_that_no_reactor_can_ask_blocks() {
    let local = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let quic = [
        Upstream::doq(local(853), "dns.test"),
        Upstream::doh3(local(443), "dns.test", "/dns-query"),
    ];
    let over_tcp = [
        Upstream::udp(local(5399)),
        Upstream::dot(local(853), "dns.test"),
        Upstream::doh(local(443), "dns.test", "/dns-query"),
    ];
    let dnscrypt = [
        Upstream::udp(local(5399)),
        Upstream::dnscrypt(local(5443), "2.dnscrypt-cert.dns.test", [0; 32], None),
    ];
    for (blocks, upstreams) in [
        (false, quic.to_vec()),
        (false, over_tcp.to_vec()),
        (true, dnscrypt.to_vec()),
    ] {
        let forwarder = Forwarder::with_upstreams(upstreams, Duration::from_secs(1));
        assert_eq!(matches!(Base::from(forwarder), Base::Blocking(_)), blocks);
    }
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

#[test]
fn an_answer_to_an_earlier_ticket_does_not_count() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    net.start(0, Instant::now(), 0);
    let mut state = net.state.borrow_mut();
    let earlier = state.waits.ticket(0);
    let ticket = state.waits.ticket(0);
    state.waits.woken.push((ticket, Some(Arrival::Mail)));
    state.waits.woken.push((earlier, Some(Arrival::Lost)));
    assert_eq!(state.next_woken(), Some(0));
    assert!(matches!(state.waits.arrived, Some(Arrival::Mail)));
    assert_eq!(state.next_woken(), None);
    let ticket = state.waits.ticket(0);
    assert!(
        state.waits.arrived.is_none(),
        "앞서 기다린 것의 소식이 남았습니다"
    );
    state.waits.woken.push((ticket, Some(Arrival::Mail)));
    state.waits.list.clear();
    assert_eq!(state.next_woken(), None);
}

#[test]
fn a_panic_in_a_reactor_wakes_whoever_waits() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    net.start(1, Instant::now(), 0);
    let mut state = net.state.borrow_mut();
    assert_eq!(state.waits.outlive(|| 7), Some(7));
    assert_eq!(state.next_woken(), None);
    let panicked = state.waits.outlive(|| panic!("crafted answer"));
    assert_eq!(panicked, None::<()>);
    for slot in [1, 0] {
        assert_eq!(state.next_woken(), Some(slot));
        assert!(matches!(state.waits.arrived, Some(Arrival::Lost)));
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
    assert_eq!(lane.net.state.borrow().held, 2);
    lane.finish();
    assert_eq!(lane.net.state.borrow().held, 0);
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
fn a_query_that_waited_or_holds_room_or_is_alone_is_not_refused() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let log = QueryLog::off();
    let cx = Cx {
        net: &net,
        log: &log,
    };
    let admitted = |exchanges| {
        let upstreams = vec![SocketAddr::from(([127, 0, 0, 1], 5399)); exchanges];
        let forwarder = Forwarder::new(upstreams, Duration::from_secs(1));
        let base = forwarder.with_strategy(Strategy::Parallel).into();
        cx.net.admit(Some(&base))
    };
    net.start(0, Instant::now(), 0);
    assert!(admitted(1));
    net.limit_to(&NONE_LEFT);
    assert!(admitted(2), "자리를 쥔 질의를 물렸습니다");
    assert_eq!(net.state.borrow().held, 2);

    net.start(1, Instant::now(), 0);
    assert!(!admitted(1) && net.refused() && !net.has_room());
    net.end(0);
    assert!(net.has_room(), "혼자 남은 질의도 받지 않습니다");
    net.start(0, Instant::now(), 0);
    assert!(admitted(9), "하나뿐인 질의를 물렸습니다");

    net.start(1, Instant::now(), 0);
    net.lose_reactors();
    assert_eq!(net.next_woken(), Some(1));
    assert!(admitted(1), "기다렸던 질의를 물렸습니다");
}

#[test]
fn a_renewal_leaves_the_query_that_waits_for_room_as_it_is() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let [_, base] = bases();
    net.start(0, Instant::now(), 0);
    assert!(net.admit(Some(&base)));
    net.limit_to(&NONE_LEFT);
    let admitted = || net.admit(Some(&base));
    assert!(!net.renewing(1, Instant::now(), 0, admitted));
    assert!(!net.refused(), "거절된 갱신의 자리를 기다립니다");
    net.end(1);

    net.start(1, Instant::now(), 0);
    assert!(!admitted());
    for run in [&admitted as &dyn Fn() -> bool, &|| true] {
        net.renewing(2, Instant::now(), 0, run);
        assert!(net.refused() && !net.has_room());
        net.end(2);
    }
    net.end(0);
    assert!(net.has_room());
}

#[test]
fn a_query_takes_room_for_its_own_bytes_too() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let log = QueryLog::off();
    let cx = Cx {
        net: &net,
        log: &log,
    };
    let forwarder = Forwarder::new(vec![([127, 0, 0, 1], 5399).into()], Duration::from_secs(1));
    let base = Base::from(forwarder);
    for (bytes, asking, copied) in [
        (0, 1, 1),
        (EXCHANGE_BYTES - 1, 1, 1),
        (3 * EXCHANGE_BYTES, 4, 7),
    ] {
        for (base, held) in [(Some(&base), asking), (None, copied)] {
            net.start(0, Instant::now(), bytes);
            assert!(cx.net.admit(base));
            assert_eq!(net.state.borrow().held, held, "{bytes} 바이트");
            net.end(0);
        }
    }
    net.start(0, Instant::now(), 0);
    assert!(cx.net.admit(Some(&base)));
    net.start(1, Instant::now(), EXCHANGE_BYTES);
    static SMALL: Rooms = Rooms::new(|| 7);
    net.limit_to(&SMALL);
    assert!(!cx.net.admit(None), "질의의 사본이 들어갈 자리가 없습니다");
    assert!(net.refused() && !net.has_room());
    static ENOUGH: Rooms = Rooms::new(|| 8);
    net.limit_to(&ENOUGH);
    assert!(net.has_room());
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
    signed.questions[0].name = Name::from_str("signed.example").unwrap();
    let now = onetdns_core::unix_now();
    onetdns_dnssec::tsig::sign_message(&mut signed, &key, now, None).unwrap();
    let tcp = RequestCtx {
        transport: Transport::Do53Tcp,
        ..ctx()
    };
    assert_eq!(lane.submit(&q("first.example")), LaneDisposition::Submitted);
    let mut rooms = lane.net.state.borrow().held;
    for (request, keeps_all) in [(long, false), (signed, true)] {
        let packet = request.try_encode().unwrap();
        assert!(packet.len() > 58_000);
        let kept = onetdns_core::test_alloc::kept(|| {
            let submitted = lane.submit_packet(&packet, &tcp);
            assert_eq!(submitted, LaneDisposition::Submitted);
        });
        let taken = lane.net.state.borrow().held - rooms;
        rooms += taken;
        assert_eq!((kept > packet.len(), taken > 1), (keeps_all, keeps_all));
        assert!(kept < (taken + 1) * EXCHANGE_BYTES, "{kept} / {taken}");
    }
}

#[test]
fn a_query_asked_alone_gives_its_room_back() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let mut asked = Alone::new(&net);
    asked.ask(async { (net.admit(None), net.state.borrow().held) });
    assert_eq!(asked.next(None), Some((true, 1)));
    assert_eq!(net.state.borrow().held, 0);
}

#[test]
fn a_query_that_waited_renews_the_answer_it_then_meets() {
    fn say(request: &Message) -> ResolveOutcome {
        let mut answer = address(request, 300, NEW);
        if request.questions[0].qtype == RecordType::AAAA {
            answer.answers.clear();
        }
        ResolveOutcome::Response(answer)
    }
    let request = q("popular.example");
    let layer = about_to_expire(Answering::new(say), &request);
    let cache = layer.handle().clone();
    let server = dns64_over(layer);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let mut both = request.clone();
    both.questions[0].qtype = RecordType::AAAA;
    assert_eq!(lane.submit(&both), LaneDisposition::Submitted);
    lane.run_until(|_| cache.remaining_secs(&request) > Some(100));
}

#[test]
fn a_renewal_that_ends_at_once_gives_its_room_back() {
    let request = q("popular.example");
    let layer = about_to_expire(Answering::new(new_address), &request);
    let cache = layer.handle().clone();
    let due = cache.due(&request);
    let server = server_over("", layer);
    server.blocking.close(None);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    assert_eq!(lane.submit(&request), LaneDisposition::Respond);
    assert!(cache.due(&request) > due);
    assert_eq!(lane.net.state.borrow().held, 0);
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
        assert_eq!(lane.net.state.borrow().held, 0);
    }
}

#[cfg(unix)]
#[test]
fn a_query_without_a_socket_waits_for_one_until_its_time_is_up() {
    crate::testing::run_alone("native::net::tests::waits_for_a_socket");
}

#[cfg(unix)]
#[test]
fn waits_for_a_socket() {
    if !crate::testing::in_child() {
        return;
    }
    crate::testing::lower_descriptor_limit();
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
        let state = lane.net.state.borrow();
        let mut recursing = state.recursing.iter();
        assert!(
            recursing.all(|running| running.asked == 1),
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
        features.chain = Arc::new(within(300).into());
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

struct Gate {
    asked: mpsc::SyncSender<()>,
    open: Mutex<mpsc::Receiver<()>>,
}

impl Resolver for Gate {
    fn resolve(&self, request: &Message) -> Option<Message> {
        self.asked.send(()).unwrap();
        let open = self.open.lock_recover();
        open.recv_timeout(Duration::from_secs(5)).ok()?;
        FixedAnswer.resolve(request)
    }
}

fn gated() -> (NativeServer, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
    let (asked, was_asked) = mpsc::sync_channel(4);
    let (opened, open) = mpsc::sync_channel(4);
    let gate = Gate {
        asked,
        open: Mutex::new(open),
    };
    let layer = CacheLayer::new(64, 1, 0, 86_400, 0, 86_400);
    let chain = over(Arc::new(gate), layer);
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
        assert_eq!(answer.questions[0].name.to_string(), "OK.example.");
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
        crate::testing::wait_until("부르는 쪽의 합류", || {
            server.features.load().chain.followed()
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
    let state = lane.net.state.borrow();
    assert!(state.waits.list.is_empty() && state.waits.list.capacity() <= 4);
    assert_eq!((state.held, state.timers.next_due()), (0, None));
}
