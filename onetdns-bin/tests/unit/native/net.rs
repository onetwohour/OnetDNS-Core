use super::*;
use crate::native::NativeServer;
use std::net::SocketAddr;
use std::sync::mpsc;

use onetdns_forward::{Strategy, Upstream};
use onetdns_proto::{Name, RecordType, ResponseCode};
use onetdns_recurse::Recursor;
use onetdns_runtime::{Handler, LaneDisposition};

use crate::resolver::layers::FallbackLayer;

use crate::cache::CacheLayer;
use crate::native::testing::*;
use crate::resolver::testing::over;

static NONE_LEFT: onetdns_core::upstream::Pool = onetdns_core::upstream::Pool::new(|| 0);

impl LaneNet<'_> {
    pub(crate) fn limit_to(&self, pool: &'static onetdns_core::upstream::Pool) {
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

fn dns64_over(base: Base) -> NativeServer {
    let server = server_over("", base);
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
    net.start(0, Instant::now());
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
    net.start(1, Instant::now());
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
fn only_a_query_that_neither_waited_nor_holds_room_is_refused() {
    let (poller, blocking) = (Poller::new().unwrap(), Pool::new("test", Closures, 0));
    let net = LaneNet::new(&poller, &blocking);
    let log = QueryLog::off();
    let cx = Cx {
        net: Net::Lane(&net),
        log: &log,
        refresh: false,
    };
    let admitted = |exchanges| {
        let upstreams = vec![SocketAddr::from(([127, 0, 0, 1], 5399)); exchanges];
        let forwarder = Forwarder::new(upstreams, Duration::from_secs(1));
        cx.net
            .admit(&forwarder.with_strategy(Strategy::Parallel).into())
    };
    net.start(0, Instant::now());
    assert!(admitted(1));
    net.limit_to(&NONE_LEFT);
    assert!(admitted(2), "자리를 쥔 질의를 물렸습니다");
    assert_eq!(net.state.borrow().held, 2);
    net.end(0);

    net.start(0, Instant::now());
    assert!(!admitted(1) && net.refused());
    net.start(0, Instant::now());
    net.lose_reactors();
    assert_eq!(net.next_woken(), Some(0));
    assert!(admitted(1), "기다렸던 질의를 물렸습니다");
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
        assert!(lane.lane.busy());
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
