use super::*;
use std::cell::Cell;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::test_alloc;
use onetdns_core::test_sockets::udp_server;
use onetdns_core::test_time::WAIT;
use onetdns_proto::{DnsClass, RecordType, ResponseCode, EDNS_CLIENT_SUBNET, EDNS_PADDING};

use crate::deadline::INITIAL_RTO;
use crate::forwarder::Strategy;
use crate::testing::reactor::{forwarder, gate, TestReactor};
use crate::testing::{
    answer_for, answer_once, assert_port_free, mock_udp, query, spawn_tcp_answerer,
    spawn_udp_tcp_upstream, tcp_upstream, AfterAnswer, TcpReply,
};
use crate::upstream::Upstream;

fn gathering_upstream(count: usize) -> SocketAddr {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        let mut buffer = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buffer) {
            let query = (buffer[..n].to_vec(), from);
            if !held.contains(&query) {
                held.push(query);
            }
            if held.len() == count {
                for (query, from) in held.drain(..) {
                    let request = Message::parse(&query).unwrap();
                    let reply = answer_for(&request, Ipv4Addr::new(10, 0, 0, 1));
                    let _ = socket.send_to(&reply.try_encode().unwrap(), from);
                }
            }
        }
    });
    addr
}

fn scripted_upstream(reply: fn(&Message) -> Message) -> (SocketAddr, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = asked.clone();
    let addr = udp_server(([127, 0, 0, 1], 0), move |request| {
        counter.fetch_add(1, Ordering::Relaxed);
        reply(request)
    });
    (addr, asked)
}

fn servfail(request: &Message) -> Message {
    let mut reply = empty(request);
    reply.header.rcode = ResponseCode::ServFail.0;
    reply
}

fn empty(request: &Message) -> Message {
    let mut reply = answer_for(request, Ipv4Addr::UNSPECIFIED);
    reply.answers.clear();
    reply
}

#[test]
fn many_queries_are_in_flight_on_one_thread() {
    const QUERIES: usize = 8;
    let forwarder = forwarder(
        vec![Upstream::udp(gathering_upstream(QUERIES))],
        Strategy::Sequential,
    );
    let mut reactor = TestReactor::new();
    for token in 0..QUERIES as Token {
        let request = query(&format!("q{token}.gather.test"));
        assert!(matches!(
            reactor.submit(&forwarder, &request, token),
            Submit::Accepted
        ));
    }
    assert_eq!(reactor.live(), QUERIES);

    let answered = reactor.answers(QUERIES);
    assert!(
        answered
            .iter()
            .map(|(token, ..)| *token)
            .eq(0..QUERIES as Token),
        "업스트림은 질의 {QUERIES}개가 모두 도착해야 답하므로, 하나씩 묻는 경로는 답을 받지 못합니다"
    );
    assert_eq!(reactor.live(), 0);
}

thread_local! {
    static SOCKETS: Cell<usize> = const { Cell::new(0) };
}

impl ForwardReactor<'_> {
    pub(crate) fn set_sockets(&mut self, sockets: usize) {
        SOCKETS.set(sockets);
        self.left = || SOCKETS.get();
    }

    pub(crate) fn next_renewal(&self) -> Option<Instant> {
        self.sockets.keys.next_wake()
    }

    pub(crate) fn is_settled(&self) -> bool {
        self.sockets.links.is_settled()
    }

    pub(crate) fn is_connecting(&self) -> bool {
        self.sockets.links.is_connecting()
    }
}

#[test]
fn a_full_lane_takes_only_what_it_already_asks() {
    let upstream = mock_udp(Ipv4Addr::new(10, 0, 0, 3));
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    reactor.set_sockets(1);
    assert!(matches!(
        reactor.submit(&forwarder, &query("first.test"), 1),
        Submit::Accepted
    ));
    assert!(matches!(
        reactor.submit(&forwarder, &query("second.test"), 2),
        Submit::Full
    ));
    assert!(matches!(
        reactor.submit(&forwarder, &query("first.test"), 3),
        Submit::Merged
    ));
    assert_eq!(reactor.finish(2).len(), 2);
    assert!(matches!(
        reactor.submit(&forwarder, &query("second.test"), 2),
        Submit::Accepted
    ));
}

#[test]
fn a_query_fits_only_with_a_socket_for_each_upstream_it_asks_at_once() {
    let upstreams = [(); 2].map(|()| Upstream::udp(mock_udp(Ipv4Addr::new(10, 0, 0, 4))));
    let forwarder = forwarder(upstreams.into(), Strategy::Parallel);
    let mut reactor = TestReactor::new();
    for (sockets, fit) in [(1, 1), (3, 1), (4, 2)] {
        reactor.set_sockets(sockets);
        for (token, name) in (0..).zip(["first.test", "second.test", "third.test"]) {
            let submitted = reactor.submit(&forwarder, &query(name), token);
            assert_eq!(
                matches!(submitted, Submit::Accepted),
                token < fit,
                "소켓 {sockets}개로 업스트림 둘에 동시에 묻는 질의는 {fit}개까지 받아야 합니다"
            );
        }
        assert_eq!(reactor.finish(fit as usize).len(), fit as usize);
        assert_eq!(reactor.live(), 0);
    }
}

#[test]
fn identical_queries_ask_upstream_once() {
    let address = Ipv4Addr::new(10, 0, 0, 2);
    let (upstream, asked) =
        scripted_upstream(|request| answer_for(request, Ipv4Addr::new(10, 0, 0, 2)));
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    assert!(matches!(
        reactor.submit(&forwarder, &query("merge.test"), 1),
        Submit::Accepted
    ));
    assert!(matches!(
        reactor.submit(&forwarder, &query("MERGE.test"), 2),
        Submit::Merged
    ));
    assert_eq!(
        reactor.live(),
        1,
        "대소문자만 다른 질의는 한 교환으로 합쳐야 합니다"
    );

    assert_eq!(
        reactor.answers(2),
        [(1, Some(address), 0), (2, Some(address), 0)]
    );
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    for (token, name) in [(3, "other.test"), (4, "merge.test")] {
        assert!(
            matches!(
                reactor.submit(&forwarder, &query(name), token),
                Submit::Accepted
            ),
            "{name}: 끝난 교환의 자리를 이어받은 다른 질의에 합쳤습니다"
        );
    }
}

fn from_subnet(query: &mut Message, net: u8) {
    let options = &mut query.edns.get_or_insert_default().options;
    assert!(options.set(EDNS_CLIENT_SUBNET, &[0, 1, 24, 0, 192, 0, net]));
}

fn merging() -> Message {
    let mut query = query("merge.test");
    from_subnet(&mut query, 1);
    query
}

const DIFFERENCES: [(&str, fn(&mut Message)); 9] = [
    ("이름", |request| {
        request.question.as_mut().unwrap().name = query("other.test").asked().name.clone();
    }),
    ("형", |request| {
        request.question.as_mut().unwrap().qtype = RecordType::AAAA
    }),
    ("클래스", |request| {
        request.question.as_mut().unwrap().qclass = DnsClass(3)
    }),
    ("RD", |request| request.header.recursion_desired = false),
    ("AD", |request| request.header.authentic_data = true),
    ("CD", |request| request.header.checking_disabled = true),
    ("DO", |request| {
        request.edns.as_mut().unwrap().dnssec_ok = true
    }),
    ("서브넷", |request| from_subnet(request, 2)),
    ("옵션 없음", |request| request.edns = None),
];

#[test]
fn only_the_same_question_is_asked_once() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let upstream = Upstream::udp(silent.local_addr().unwrap());
    let forwarder = forwarder(vec![upstream], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    let mut submit = |request: &Message| reactor.submit(&forwarder, request, 1);
    assert!(matches!(submit(&merging()), Submit::Accepted));
    let mut louder = merging();
    louder.question = query("MERGE.test").question;
    assert!(matches!(submit(&louder), Submit::Merged));
    for (what, change) in DIFFERENCES {
        let mut request = merging();
        change(&mut request);
        assert!(matches!(submit(&request), Submit::Accepted), "{what}");
        assert!(matches!(submit(&request), Submit::Merged), "{what}");
        assert!(matches!(submit(&merging()), Submit::Merged), "{what}");
    }
    let mut unasked = query("merge.test");
    unasked.question = None;
    assert!(matches!(submit(&unasked), Submit::Rejected));
}

#[test]
fn questions_that_only_share_a_hash_are_asked_apart() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let upstream = Upstream::udp(silent.local_addr().unwrap());
    let forwarder = forwarder(vec![upstream], Strategy::Sequential);
    for (what, change) in DIFFERENCES {
        let mut reactor = TestReactor::new();
        let one = merging();
        assert!(matches!(
            reactor.submit(&forwarder, &one, 1),
            Submit::Accepted
        ));
        let slot = *reactor.asking.values().next().unwrap();
        let mut other = one;
        change(&mut other);
        let hash = Wanted::of(&other).unwrap().hashed(&reactor.hasher);
        reactor.asking.insert(hash, slot);
        assert!(
            matches!(reactor.submit(&forwarder, &other, 2), Submit::Accepted),
            "{what}: 해시만 같은 다른 질의에 합쳤습니다"
        );
    }
}

#[test]
fn an_exchange_that_ends_leaves_the_newer_one_to_be_joined() {
    let answering = mock_udp(Ipv4Addr::new(10, 0, 0, 5));
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let [older, newer] = [answering, silent.local_addr().unwrap()]
        .map(|addr| forwarder(vec![Upstream::udp(addr)], Strategy::Sequential));
    let mut reactor = TestReactor::new();
    for (token, forwarder) in [(1, &older), (2, &newer)] {
        let submitted = reactor.submit(forwarder, &query("same.test"), token);
        assert!(matches!(submitted, Submit::Accepted));
    }
    assert_eq!(reactor.answers(1)[0].0, 1);
    assert!(matches!(
        reactor.submit(&newer, &query("same.test"), 3),
        Submit::Merged
    ));
}

#[test]
fn a_servfail_moves_on_to_the_next_upstream() {
    let (failing, _) = scripted_upstream(servfail);
    let good = mock_udp(Ipv4Addr::new(10, 0, 0, 3));
    let forwarder = forwarder(
        vec![Upstream::udp(failing), Upstream::udp(good)],
        Strategy::Sequential,
    );
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("failover.test"), 7);

    assert_eq!(
        reactor.answers(1),
        [(7, Some(Ipv4Addr::new(10, 0, 0, 3)), 1)]
    );
    assert!(reactor.asking.is_empty());
    let stats = forwarder.stats();
    assert_eq!((stats[0].ok, stats[0].fail), (0, 1));
    assert_eq!((stats[1].ok, stats[1].fail), (1, 0));
}

#[test]
fn an_ended_exchange_leaves_only_its_memory_to_the_next() {
    let upstream = mock_udp(Ipv4Addr::new(10, 0, 0, 9));
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    let mut ask = |requests: &[Message], lasts: Duration| {
        let before = test_alloc::allocations();
        for (token, request) in requests.iter().enumerate() {
            reactor.submit(&forwarder, request, token as Token);
        }
        let allocations = test_alloc::allocations() - before;
        reactor.pass(lasts);
        let done = reactor.finish(requests.len());
        assert_eq!((done.len(), reactor.live()), (requests.len(), 0));
        assert_eq!(Arc::strong_count(&forwarder), 1);
        let spares = reactor.spares.iter();
        let batch = forwarder.batch();
        assert!(spares
            .clone()
            .all(|spare| spare.attempts.capacity() == batch));
        let rooms = spares.map(|spare| spare.wire.capacity());
        (allocations, reactor.spares.capacity(), rooms.max())
    };
    let burst = |size: usize| {
        let names = (0..size).map(|n| query(&format!("n{n}.of{size}.test")));
        names.collect::<Vec<_>>()
    };
    let rounds = [(); 8].map(|()| ask(&burst(8), Duration::ZERO).0);
    assert_eq!(rounds.iter().min(), Some(&0), "{rounds:?}");
    let _ = [64, 1].map(|size| ask(&burst(size), Duration::ZERO));

    let mut long = query("long.test");
    let options = &mut long.edns.get_or_insert_default().options;
    options.push(EDNS_PADDING, &[0; 10_000]);
    let (_, places, longest) = ask(&[long], forwarder.timeout());
    assert!((1..=8).contains(&places), "{places}");
    assert!(longest < Some(1_000), "{longest:?}");
}

#[test]
fn an_answered_udp_try_lets_go_of_its_port() {
    let (upstream, asked) = answer_once(Ipv4Addr::new(10, 0, 0, 9));
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("port.test"), 1);

    assert_eq!(
        reactor.answers(1),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 9)), 0)]
    );
    assert_port_free(asked.join().unwrap().port());
}

#[test]
fn an_answer_sent_twice_ends_one_wait_after_its_query() {
    let limit = Some(Duration::from_secs(10));
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    upstream.set_read_timeout(limit).unwrap();
    let address = upstream.local_addr().unwrap();
    let forwarder = forwarder(vec![Upstream::udp(address)], Strategy::Sequential);
    for slot_reused in [false, true] {
        let mut reactor = TestReactor::new();
        reactor.submit(&forwarder, &query("twice.test"), 1);
        let udp = &mut reactor.sockets.udp;
        let spare = udp.open(outgoing_bind(address), 0).unwrap();

        let mut buffer = [0; 512];
        let (n, from) = upstream.recv_from(&mut buffer).unwrap();
        let request = Message::parse(&buffer[..n]).unwrap();
        let reply = answer_for(&request, Ipv4Addr::new(10, 0, 0, 2));
        for _ in 0..2 {
            let wire = reply.try_encode().unwrap();
            upstream.send_to(&wire, from).unwrap();
        }
        assert_eq!(reactor.finish(1).len(), 1);
        reactor.sockets.udp.close(spare);
        if slot_reused {
            reactor.submit(&forwarder, &query("another.test"), 2);
            upstream.recv_from(&mut buffer).unwrap();
        }

        reactor.turn(Duration::ZERO);
        let woken = reactor.turn(Duration::ZERO);
        assert_eq!(woken, 0, "끝난 질의의 소켓이 대기를 거듭 깨웁니다");
    }
}

#[test]
fn a_silent_upstream_moves_on_after_its_share_of_the_time() {
    let silent = [(); 2].map(|()| onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap());
    let good = mock_udp(Ipv4Addr::new(10, 0, 0, 4));
    let forwarder = forwarder(
        vec![
            Upstream::udp(silent[0].local_addr().unwrap()),
            Upstream::udp(silent[1].local_addr().unwrap()),
            Upstream::udp(good),
        ],
        Strategy::Sequential,
    );
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("silent.test"), 1);
    reactor.pass(Duration::from_millis(1_400));
    assert_eq!(
        reactor.answers(1),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 4)), 2)],
        "답하지 않는 업스트림이 제 몫보다 오래 시간을 썼습니다"
    );
}

#[test]
fn a_silent_upstream_is_asked_again_until_its_time_is_over() {
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let address = upstream.local_addr().unwrap();
    let mut buffer = [0; 512];
    let mut asked = || {
        let (n, from) = upstream.recv_from(&mut buffer).unwrap();
        (buffer[..n].to_vec(), from)
    };
    let timeout = Duration::from_secs(5);
    let forwarder = Arc::new(Forwarder::with_upstreams(
        vec![Upstream::udp(address)],
        timeout,
    ));
    let mut reactor = TestReactor::new();
    let now = reactor.now;
    reactor.submit(&forwarder, &query("silent.test"), 1);
    let first = asked();
    for seconds in [1, 3] {
        let at = now + Duration::from_secs(seconds);
        assert_eq!(reactor.next_wake(), Some(at));
        reactor.now = at;
        reactor.advance(&[]);
        assert_eq!(
            asked(),
            first,
            "{seconds}초 뒤에 처음과 다른 질의나 포트로 다시 물었습니다"
        );
    }

    let end = reactor.next_wake().unwrap();
    assert!(end <= now + timeout);
    reactor.now = end;
    reactor.advance(&[]);
    assert!(matches!(
        reactor.done.as_slice(),
        [Completion::Fail(1, ForwardError::Timeout)]
    ));
    upstream.set_nonblocking(true).unwrap();
    assert!(
        upstream.recv_from(&mut [0; 512]).is_err(),
        "업스트림의 시간이 다한 뒤에 다시 물었습니다"
    );
}

#[test]
fn a_lost_query_goes_out_again_by_what_the_upstream_took_before() {
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let address = upstream.local_addr().unwrap();
    let forwarder = forwarder(vec![Upstream::udp(address)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    let receive = || {
        let mut buffer = [0; 512];
        let (n, from) = upstream.recv_from(&mut buffer).unwrap();
        (Message::parse(&buffer[..n]).unwrap(), from)
    };
    let answered = |reactor: &mut TestReactor, after: Duration| {
        let (request, from) = receive();
        reactor.pass(after);
        let reply = answer_for(&request, Ipv4Addr::new(10, 0, 0, 2));
        upstream
            .send_to(&reply.try_encode().unwrap(), from)
            .unwrap();
        reactor.answers(1)[0].0
    };
    let millis = Duration::from_millis;
    let patience = || forwarder.stat(0).patience();

    reactor.submit(&forwarder, &query("answered.test"), 1);
    assert_eq!(answered(&mut reactor, millis(150)), 1);
    assert_eq!(patience(), millis(300));

    reactor.submit(&forwarder, &query("lost.test"), 2);
    assert_eq!(reactor.next_wake(), Some(reactor.now + millis(300)));
    receive();
    reactor.pass(millis(300));
    assert_eq!(answered(&mut reactor, millis(10)), 2);
    assert_eq!(patience(), millis(620));

    reactor.submit(&forwarder, &query("next.test"), 3);
    assert_eq!(answered(&mut reactor, millis(10)), 3);
    assert!(patience() < millis(300), "손실 뒤에 {:?}", patience());
}

#[test]
fn a_tcp_query_needs_a_socket_until_its_server_shares_one() {
    let (upstream, _) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    let forwarder = forwarder(vec![Upstream::tcp(upstream)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    reactor.set_sockets(1);
    for (round, fits) in [(0, false), (1, false), (2, true)] {
        for (token, name) in [(1, "first.test"), (2, "second.test")] {
            let submitted = reactor.submit(&forwarder, &query(name), token);
            let taken = token == 1 || fits;
            assert_eq!(matches!(submitted, Submit::Accepted), taken, "{round}회차");
        }
        let want = 1 + usize::from(fits);
        assert_eq!(reactor.answers(want).len(), want);
    }
}

#[test]
fn every_upstream_failing_gives_the_best_answer() {
    let upstreams = [empty, servfail, empty]
        .into_iter()
        .map(|reply| Upstream::udp(scripted_upstream(reply).0))
        .collect();
    let forwarder = forwarder(upstreams, Strategy::Sequential);
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("servfail.test"), 3);

    let done = reactor.finish(1);
    let Some(Completion::Answer(3, message, 1)) = done.first() else {
        panic!("가장 나은 답과 그 답을 준 업스트림을 함께 돌려줘야 합니다");
    };
    assert_eq!(message.header.rcode, ResponseCode::ServFail.0);
}

#[test]
fn a_truncated_answer_is_asked_again_over_tcp() {
    let upstream = spawn_udp_tcp_upstream(|request| {
        let mut reply = answer_for(request, Ipv4Addr::new(10, 0, 0, 5));
        reply.answers.clear();
        reply.header.truncated = true;
        reply.try_encode().unwrap()
    });
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    for token in 0..2 {
        reactor.submit(&forwarder, &query("truncated.test"), token);
        assert_eq!(
            reactor.answers(1),
            [(token, Some(Ipv4Addr::new(9, 9, 9, 9)), 0)],
            "잘린 UDP 답 대신 TCP 로 다시 받은 답이 나가야 합니다"
        );
    }
    assert_eq!(
        forwarder.stat(0).patience(),
        INITIAL_RTO,
        "UDP 와 TCP 로 두 번 묻는 데 든 시간을 답 하나의 시간으로 셌습니다"
    );
}

#[test]
fn a_datagram_that_does_not_answer_the_query_is_dropped() {
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = upstream.local_addr().unwrap();
    let forger = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        while let Ok((n, from)) = upstream.recv_from(&mut buffer) {
            let Ok(request) = Message::parse(&buffer[..n]) else {
                continue;
            };
            let forged = answer_for(&request, Ipv4Addr::new(6, 6, 6, 6));
            let _ = forger.send_to(&forged.try_encode().unwrap(), from);
            let mut other_id = forged.clone();
            other_id.header.id ^= 1;
            let mut other_name = forged;
            other_name.question = query("other.test").question;
            for wrong in [other_id, other_name] {
                let _ = upstream.send_to(&wrong.try_encode().unwrap(), from);
            }
            std::thread::sleep(Duration::from_millis(20));
            let real = answer_for(&request, Ipv4Addr::new(10, 0, 0, 6));
            let _ = upstream.send_to(&real.try_encode().unwrap(), from);
        }
    });
    let forwarder = forwarder(vec![Upstream::udp(addr)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("forged.test"), 1);

    assert_eq!(
        reactor.answers(1),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 6)), 0)]
    );
}

#[test]
fn a_tcp_connection_is_watched_only_for_what_its_exchange_waits_for() {
    let address = Ipv4Addr::new(10, 0, 0, 9);
    let (gate, gated) = gate();
    let (addr, _) = tcp_upstream(move |_, request| {
        gated.wait();
        TcpReply::Answer(answer_for(request, address))
    });
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("tcp.test"), 1);
    reactor.wait_for(|_| gate.reached() == 1);
    let quiet = Duration::from_millis(100);
    assert_eq!(reactor.turn(quiet), 0, "답을 기다리는 동안 깨어납니다");
    gate.open();
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    assert_eq!(reactor.turn(quiet), 0, "답을 받은 뒤에도 깨어납니다");
}

fn blackhole() -> (UdpSocket, SocketAddr) {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

fn beaten_by(quick: Ipv4Addr, other: Upstream, timeout: Duration) -> Arc<Forwarder> {
    let upstreams = vec![Upstream::udp(mock_udp(quick)), other];
    Arc::new(Forwarder::with_upstreams(upstreams, timeout).with_strategy(Strategy::Parallel))
}

fn ask_one(reactor: &mut TestReactor, forwarder: &Arc<Forwarder>, name: &str) {
    reactor.submit(forwarder, &query(name), 1);
    assert_eq!(reactor.answers(1)[0].2, 0, "{name}");
}

fn counted(forwarder: &Forwarder, upstream: usize) -> (u64, u64) {
    let report = &forwarder.stats()[upstream];
    (report.ok, report.fail)
}

#[test]
fn an_upstream_that_answers_later_is_measured_too() {
    const DELAY: Duration = Duration::from_millis(80);
    let (udp_gate, gated) = gate();
    let over_udp = udp_server(([127, 0, 0, 1], 0), move |request| {
        gated.wait();
        answer_for(request, Ipv4Addr::new(10, 0, 0, 7))
    });
    let (tcp_gate, gated) = gate();
    let (over_tcp, _) = tcp_upstream(move |_, request| {
        gated.wait();
        TcpReply::Answer(answer_for(request, Ipv4Addr::new(10, 0, 0, 6)))
    });
    for (gate, other) in [
        (udp_gate, Upstream::udp(over_udp)),
        (tcp_gate, Upstream::tcp(over_tcp)),
    ] {
        let quick = Ipv4Addr::new(10, 0, 0, 8);
        let forwarder = beaten_by(quick, other, Duration::from_secs(5));
        let mut reactor = TestReactor::new();
        ask_one(&mut reactor, &forwarder, "later.test");
        assert_eq!(counted(&forwarder, 1), (0, 0));
        assert_eq!((reactor.live(), reactor.late.len()), (0, 1));

        reactor.wait_for(|_| gate.reached() == 1);
        reactor.pass(DELAY);
        gate.open();
        reactor.wait_for(|reactor| reactor.late.is_empty());
        assert_eq!(counted(&forwarder, 1), (1, 0));
        assert_eq!(forwarder.stats()[1].ewma_ms, 80.0);
        assert_eq!(reactor.free.len(), reactor.slots.len());
        assert!(forwarder.stat(1).await_late().is_some());
    }
}

#[test]
fn a_silent_upstream_is_waited_for_once_and_counted_as_failing() {
    let (_held, silent) = blackhole();
    let quick = Ipv4Addr::new(10, 0, 0, 8);
    let patience = Duration::from_millis(600);
    let forwarder = beaten_by(quick, Upstream::udp(silent), patience);
    let mut reactor = TestReactor::new();
    let mut late_since = Vec::new();
    for at in 0..5 {
        let name = format!("silent{at}.test");
        ask_one(&mut reactor, &forwarder, &name);
        assert_eq!((reactor.live(), reactor.late.len()), (0, 1));
        let late = reactor.slots[reactor.late[0]]
            .as_ref()
            .and_then(Slot::as_query)
            .unwrap();
        late_since.push(late.attempts[0].started);
    }
    late_since.dedup();
    assert_eq!(late_since.len(), 1, "다음 질의가 기다리던 답을 버렸습니다");
    reactor.pass(patience);
    assert!(reactor.late.is_empty(), "진 시도가 끝나지 않습니다");
    assert_eq!(counted(&forwarder, 0), (5, 0));
    assert_eq!(counted(&forwarder, 1), (0, 1));

    ask_one(&mut reactor, &forwarder, "again.test");
    assert_eq!(reactor.late.len(), 1);
    drop(reactor);
    assert!(forwarder.stat(1).await_late().is_some());
}

#[test]
fn an_attempt_left_late_by_a_timer_gets_a_timer_of_its_own() {
    let (_held, silent) = blackhole();
    let quick = Ipv4Addr::new(10, 0, 0, 8);
    let forwarder = beaten_by(quick, Upstream::udp(silent), Duration::from_secs(5));
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("timer.test"), 1);
    let mut answered = Vec::new();
    reactor.poller.wait(&mut answered, Some(WAIT)).unwrap();
    assert!(!answered.is_empty());

    let due = reactor.next_wake().unwrap();
    reactor.now = due;
    reactor.advance(&[]);
    assert_eq!((reactor.done.len(), reactor.late.len()), (1, 1));
    assert!(reactor.next_wake().is_some_and(|at| at > due));
}

#[test]
fn a_query_goes_before_an_answer_nobody_waits_for() {
    let (_held, silent) = blackhole();
    let quick = Ipv4Addr::new(10, 0, 0, 8);
    let forwarder = beaten_by(quick, Upstream::udp(silent), Duration::from_secs(5));
    let mut reactor = TestReactor::new();
    reactor.set_sockets(4);
    ask_one(&mut reactor, &forwarder, "room.test");
    assert_eq!(reactor.late.len(), 1);

    reactor.set_sockets(1);
    assert!(matches!(
        reactor.submit(&forwarder, &query("short.test"), 1),
        Submit::Accepted
    ));
    assert!(
        reactor.late.is_empty(),
        "소켓이 모자란데 진 시도를 남겨 두었습니다"
    );
    assert_eq!(reactor.finish(1).len(), 1);
    assert!(
        reactor.late.is_empty(),
        "소켓이 모자란데 진 시도를 새로 남겼습니다"
    );
    assert_eq!(counted(&forwarder, 1), (0, 0));
    assert_eq!(reactor.free.len(), reactor.slots.len());
}

#[test]
fn the_parallel_strategy_asks_its_batch_at_once() {
    let (_held, silent) = blackhole();
    let fast = mock_udp(Ipv4Addr::new(10, 0, 0, 8));
    let forwarder = forwarder(
        vec![Upstream::udp(silent), Upstream::udp(fast)],
        Strategy::Parallel,
    );
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("parallel.test"), 1);

    assert_eq!(
        reactor.answers(1),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 8)), 1)]
    );
}
