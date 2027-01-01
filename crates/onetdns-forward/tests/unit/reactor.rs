use super::*;
use std::cell::Cell;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::test_alloc;
use onetdns_core::test_sockets::udp_server;
use onetdns_core::test_time::WAIT;
use onetdns_proto::{DnsClass, Edns, RecordType, ResponseCode, EDNS_PADDING};

use crate::deadline::INITIAL_RTO;
use crate::forwarder::Strategy;
use crate::testing::reactor::{answer, forwarder, run};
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

fn scripted_upstream(
    delay: Duration,
    reply: fn(&Message) -> Message,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = asked.clone();
    let addr = udp_server(([127, 0, 0, 1], 0), move |request| {
        counter.fetch_add(1, Ordering::Relaxed);
        std::thread::sleep(delay);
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
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let now = Instant::now();
    for token in 0..QUERIES as Token {
        let request = query(&format!("q{token}.gather.test"));
        assert!(matches!(
            reactor.submit(&forwarder, &request, token, now),
            Submit::Accepted
        ));
    }
    assert_eq!(reactor.live(), QUERIES);

    let done = run(&poller, &mut reactor, QUERIES, Duration::from_secs(3));
    let mut tokens: Vec<Token> = done.iter().map(|completion| answer(completion).0).collect();
    tokens.sort_unstable();
    assert_eq!(
        tokens,
        (0..QUERIES as Token).collect::<Vec<_>>(),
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
}

#[test]
fn a_full_lane_takes_only_what_it_already_asks() {
    let (upstream, _) = scripted_upstream(Duration::from_millis(50), |request| {
        answer_for(request, Ipv4Addr::new(10, 0, 0, 3))
    });
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.set_sockets(1);
    let now = Instant::now();
    assert!(matches!(
        reactor.submit(&forwarder, &query("first.test"), 1, now),
        Submit::Accepted
    ));
    assert!(matches!(
        reactor.submit(&forwarder, &query("second.test"), 2, now),
        Submit::Full
    ));
    assert!(matches!(
        reactor.submit(&forwarder, &query("first.test"), 3, now),
        Submit::Merged
    ));
    assert_eq!(
        run(&poller, &mut reactor, 2, Duration::from_secs(2)).len(),
        2
    );
    assert!(matches!(
        reactor.submit(&forwarder, &query("second.test"), 2, Instant::now()),
        Submit::Accepted
    ));
}

#[test]
fn a_query_fits_only_with_a_socket_for_each_upstream_it_asks_at_once() {
    let upstreams = [(); 2].map(|()| {
        let (upstream, _) = scripted_upstream(Duration::ZERO, |request| {
            answer_for(request, Ipv4Addr::new(10, 0, 0, 4))
        });
        Upstream::udp(upstream)
    });
    let forwarder = forwarder(upstreams.into(), Strategy::Parallel);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for (sockets, fit) in [(1, 1), (3, 1), (4, 2)] {
        reactor.set_sockets(sockets);
        for (token, name) in (0..).zip(["first.test", "second.test", "third.test"]) {
            let submitted = reactor.submit(&forwarder, &query(name), token, Instant::now());
            assert_eq!(
                matches!(submitted, Submit::Accepted),
                token < fit,
                "소켓 {sockets}개로 업스트림 둘에 동시에 묻는 질의는 {fit}개까지 받아야 합니다"
            );
        }
        let done = run(&poller, &mut reactor, fit as usize, Duration::from_secs(2));
        assert_eq!(done.len(), fit as usize);
        assert_eq!(reactor.live(), 0);
    }
}

#[test]
fn identical_queries_ask_upstream_once() {
    let (upstream, asked) = scripted_upstream(Duration::from_millis(50), |request| {
        answer_for(request, Ipv4Addr::new(10, 0, 0, 2))
    });
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let now = Instant::now();
    assert!(matches!(
        reactor.submit(&forwarder, &query("merge.test"), 1, now),
        Submit::Accepted
    ));
    assert!(matches!(
        reactor.submit(&forwarder, &query("MERGE.test"), 2, now),
        Submit::Merged
    ));
    assert_eq!(
        reactor.live(),
        1,
        "대소문자만 다른 질의는 한 교환으로 합쳐야 합니다"
    );

    let done = run(&poller, &mut reactor, 2, Duration::from_secs(2));
    assert_eq!(done.len(), 2);
    for completion in &done {
        assert_eq!(answer(completion).1, Some(Ipv4Addr::new(10, 0, 0, 2)));
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    for (token, name) in [(3, "other.test"), (4, "merge.test")] {
        assert!(
            matches!(
                reactor.submit(&forwarder, &query(name), token, Instant::now()),
                Submit::Accepted
            ),
            "{name}: 끝난 교환의 자리를 이어받은 다른 질의에 합쳤습니다"
        );
    }
}

const DIFFERENCES: [(&str, fn(&mut Message)); 6] = [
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
    ("CD", |request| request.header.checking_disabled = true),
    ("DO", |request| {
        let edns = Edns {
            dnssec_ok: true,
            ..Edns::default()
        };
        request.edns = Some(edns);
    }),
];

#[test]
fn only_the_same_question_is_asked_once() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let upstream = Upstream::udp(silent.local_addr().unwrap());
    let forwarder = forwarder(vec![upstream], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let mut submit = |request: &Message| reactor.submit(&forwarder, request, 1, Instant::now());
    assert!(matches!(submit(&query("merge.test")), Submit::Accepted));
    assert!(matches!(submit(&query("MERGE.test")), Submit::Merged));
    for (what, change) in DIFFERENCES {
        let mut request = query("merge.test");
        change(&mut request);
        assert!(matches!(submit(&request), Submit::Accepted), "{what}");
        assert!(matches!(submit(&request), Submit::Merged), "{what}");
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
    let poller = Poller::new().unwrap();
    for (what, change) in DIFFERENCES {
        let mut reactor = ForwardReactor::new(&poller);
        let one = query("merge.test");
        assert!(matches!(
            reactor.submit(&forwarder, &one, 1, Instant::now()),
            Submit::Accepted
        ));
        let slot = *reactor.asking.values().next().unwrap();
        let mut other = one;
        change(&mut other);
        let hash = Wanted::of(&other).unwrap().hashed(&reactor.hasher);
        reactor.asking.insert(hash, slot);
        assert!(
            matches!(
                reactor.submit(&forwarder, &other, 2, Instant::now()),
                Submit::Accepted
            ),
            "{what}: 해시만 같은 다른 질의에 합쳤습니다"
        );
    }
}

#[test]
fn an_exchange_that_ends_leaves_the_newer_one_to_be_joined() {
    let (answering, _) = scripted_upstream(Duration::ZERO, |request| {
        answer_for(request, Ipv4Addr::new(10, 0, 0, 5))
    });
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let [older, newer] = [answering, silent.local_addr().unwrap()]
        .map(|addr| forwarder(vec![Upstream::udp(addr)], Strategy::Sequential));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for (token, forwarder) in [(1, &older), (2, &newer)] {
        let submitted = reactor.submit(forwarder, &query("same.test"), token, Instant::now());
        assert!(matches!(submitted, Submit::Accepted));
    }
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(answer(&done[0]).0, 1);
    assert!(matches!(
        reactor.submit(&newer, &query("same.test"), 3, Instant::now()),
        Submit::Merged
    ));
}

#[test]
fn a_servfail_moves_on_to_the_next_upstream() {
    let (failing, _) = scripted_upstream(Duration::ZERO, servfail);
    let good = mock_udp(Ipv4Addr::new(10, 0, 0, 3));
    let forwarder = forwarder(
        vec![Upstream::udp(failing), Upstream::udp(good)],
        Strategy::Sequential,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("failover.test"), 7, Instant::now());

    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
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
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let mut ask = |requests: &[Message]| {
        let before = test_alloc::allocations();
        for (token, request) in requests.iter().enumerate() {
            reactor.submit(&forwarder, request, token as Token, Instant::now());
        }
        let allocations = test_alloc::allocations() - before;
        let done = run(&poller, &mut reactor, requests.len(), WAIT);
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
    let rounds = [(); 8].map(|()| ask(&burst(8)).0);
    assert_eq!(rounds.iter().min(), Some(&0), "{rounds:?}");
    let _ = [64, 1].map(|size| ask(&burst(size)));

    let mut long = query("long.test");
    let options = &mut long.edns.get_or_insert_default().options;
    options.push(EDNS_PADDING, &[0; 10_000]);
    let (_, places, longest) = ask(&[long]);
    assert!((1..=8).contains(&places), "{places}");
    assert!(longest < Some(1_000), "{longest:?}");
}

#[test]
fn an_answered_udp_try_lets_go_of_its_port() {
    let (upstream, asked) = answer_once(Ipv4Addr::new(10, 0, 0, 9));
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("port.test"), 1, Instant::now());

    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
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
    let poller = Poller::new().unwrap();
    for slot_reused in [false, true] {
        let mut reactor = ForwardReactor::new(&poller);
        reactor.submit(&forwarder, &query("twice.test"), 1, Instant::now());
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
        assert_eq!(
            run(&poller, &mut reactor, 1, Duration::from_secs(2)).len(),
            1
        );
        reactor.sockets.udp.close(spare);
        if slot_reused {
            reactor.submit(&forwarder, &query("another.test"), 2, Instant::now());
            upstream.recv_from(&mut buffer).unwrap();
        }

        let mut ready = Vec::new();
        poller.wait(&mut ready, Some(Duration::ZERO)).unwrap();
        reactor.advance(&ready, Instant::now());
        poller.wait(&mut ready, Some(Duration::ZERO)).unwrap();
        assert_eq!(ready, [], "끝난 질의의 소켓이 대기를 거듭 깨웁니다");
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
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let started = Instant::now();
    reactor.submit(&forwarder, &query("silent.test"), 1, started);

    let done = run(&poller, &mut reactor, 1, Duration::from_secs(3));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 4)), 2)]
    );
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_millis(1_800),
        "답하지 않는 업스트림이 제 몫보다 오래 시간을 썼습니다: {waited:?}"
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
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let now = Instant::now();
    reactor.submit(&forwarder, &query("silent.test"), 1, now);
    let first = asked();
    for seconds in [1, 3] {
        let at = now + Duration::from_secs(seconds);
        assert_eq!(reactor.next_wake(), Some(at));
        reactor.advance(&[], at);
        assert_eq!(
            asked(),
            first,
            "{seconds}초 뒤에 처음과 다른 질의나 포트로 다시 물었습니다"
        );
    }

    let end = reactor.next_wake().unwrap();
    assert!(end <= now + timeout);
    reactor.advance(&[], end);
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
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let receive = || {
        let mut buffer = [0; 512];
        let (n, from) = upstream.recv_from(&mut buffer).unwrap();
        (Message::parse(&buffer[..n]).unwrap(), from)
    };
    let answered = |reactor: &mut ForwardReactor, now: Instant| {
        let (request, from) = receive();
        let reply = answer_for(&request, Ipv4Addr::new(10, 0, 0, 2));
        upstream
            .send_to(&reply.try_encode().unwrap(), from)
            .unwrap();
        let mut ready = Vec::new();
        poller
            .wait(&mut ready, Some(Duration::from_secs(5)))
            .unwrap();
        reactor.advance(&ready, now);
        answer(&reactor.done.pop().expect("답이 와야 합니다")).0
    };
    let millis = Duration::from_millis;
    let patience = || forwarder.stat(0).patience();

    let now = Instant::now();
    reactor.submit(&forwarder, &query("answered.test"), 1, now);
    assert_eq!(answered(&mut reactor, now + millis(150)), 1);
    assert_eq!(patience(), millis(300));

    let now = now + millis(150);
    reactor.submit(&forwarder, &query("lost.test"), 2, now);
    assert_eq!(reactor.next_wake(), Some(now + millis(300)));
    receive();
    reactor.advance(&[], now + millis(300));
    assert_eq!(answered(&mut reactor, now + millis(310)), 2);
    assert_eq!(patience(), millis(620));

    let now = now + millis(310);
    reactor.submit(&forwarder, &query("next.test"), 3, now);
    assert_eq!(answered(&mut reactor, now + millis(10)), 3);
    assert!(patience() < millis(300), "손실 뒤에 {:?}", patience());
}

#[test]
fn a_tcp_query_needs_a_socket_until_its_server_shares_one() {
    let (upstream, _) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    let forwarder = forwarder(vec![Upstream::tcp(upstream)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.set_sockets(1);
    for (round, fits) in [(0, false), (1, false), (2, true)] {
        let now = Instant::now();
        for (token, name) in [(1, "first.test"), (2, "second.test")] {
            let submitted = reactor.submit(&forwarder, &query(name), token, now);
            let taken = token == 1 || fits;
            assert_eq!(matches!(submitted, Submit::Accepted), taken, "{round}회차");
        }
        let want = 1 + usize::from(fits);
        let done = run(&poller, &mut reactor, want, Duration::from_secs(5));
        assert_eq!(done.len(), want);
    }
}

#[test]
fn every_upstream_failing_gives_the_best_answer() {
    let upstreams = [empty, servfail, empty]
        .into_iter()
        .map(|reply| Upstream::udp(scripted_upstream(Duration::ZERO, reply).0))
        .collect();
    let forwarder = forwarder(upstreams, Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("servfail.test"), 3, Instant::now());

    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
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
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for token in 0..2 {
        reactor.submit(&forwarder, &query("truncated.test"), token, Instant::now());
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
        assert_eq!(
            done.iter().map(answer).collect::<Vec<_>>(),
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
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("forged.test"), 1, Instant::now());

    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 6)), 0)]
    );
}

#[test]
fn a_tcp_connection_is_watched_only_for_what_its_exchange_waits_for() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut framed = [0; 512];
        let n = stream.read(&mut framed).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let request = Message::parse(&framed[2..n]).unwrap();
        let answer = answer_for(&request, Ipv4Addr::new(10, 0, 0, 9));
        let wire = answer.try_encode().unwrap();
        let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
        framed.extend(wire);
        stream.write_all(&framed).unwrap();
        let _ = stream.read(&mut [0]);
    });
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("tcp.test"), 1, Instant::now());
    let (mut ready, mut waits) = (Vec::new(), 0);
    loop {
        reactor.advance(&ready, Instant::now());
        if !reactor.done.is_empty() {
            break;
        }
        let wake = reactor.next_wake().unwrap();
        let left = wake.saturating_duration_since(Instant::now());
        poller.wait(&mut ready, Some(left)).unwrap();
        waits += 1;
    }
    let (_, address, _) = answer(&reactor.done[0]);
    assert_eq!(address, Some(Ipv4Addr::new(10, 0, 0, 9)));
    assert!(waits < 10, "답을 기다리는 동안 {waits}번 깨어났습니다");

    let quiet = Duration::from_millis(100);
    poller.wait(&mut ready, Some(quiet)).unwrap();
    assert!(ready.is_empty(), "답을 받은 뒤에도 깨어납니다");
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

fn ask_one(poller: &Poller, reactor: &mut ForwardReactor, forwarder: &Arc<Forwarder>, name: &str) {
    reactor.submit(forwarder, &query(name), 1, Instant::now());
    let done = run(poller, reactor, 1, Duration::from_secs(5));
    assert_eq!(answer(&done[0]).2, 0, "{name}");
}

fn counted(forwarder: &Forwarder, upstream: usize) -> (u64, u64) {
    let report = &forwarder.stats()[upstream];
    (report.ok, report.fail)
}

fn run_late(poller: &Poller, reactor: &mut ForwardReactor) {
    let until = Instant::now() + Duration::from_secs(5);
    while !reactor.late.is_empty() {
        assert!(Instant::now() < until, "진 시도가 끝나지 않습니다");
        assert!(run(poller, reactor, 1, Duration::from_millis(20)).is_empty());
    }
}

#[test]
fn an_upstream_that_answers_later_is_measured_too() {
    const DELAY: Duration = Duration::from_millis(80);
    let (slow, _) = scripted_upstream(DELAY, |request| {
        answer_for(request, Ipv4Addr::new(10, 0, 0, 7))
    });
    let over_tcp = tcp_upstream(|_, request| {
        std::thread::sleep(DELAY);
        TcpReply::Answer(answer_for(request, Ipv4Addr::new(10, 0, 0, 6)))
    });
    for other in [Upstream::udp(slow), Upstream::tcp(over_tcp.0)] {
        let quick = Ipv4Addr::new(10, 0, 0, 8);
        let forwarder = beaten_by(quick, other, Duration::from_secs(5));
        let poller = Poller::new().unwrap();
        let mut reactor = ForwardReactor::new(&poller);
        ask_one(&poller, &mut reactor, &forwarder, "later.test");
        assert_eq!(counted(&forwarder, 1), (0, 0));
        assert_eq!((reactor.live(), reactor.late.len()), (0, 1));

        run_late(&poller, &mut reactor);
        assert_eq!(counted(&forwarder, 1), (1, 0));
        assert!(forwarder.stats()[1].ewma_ms >= DELAY.as_secs_f64() * 1_000.0);
        assert_eq!(reactor.free.len(), reactor.slots.len());
        assert!(forwarder.stat(1).await_late().is_some());
    }
}

#[test]
fn a_silent_upstream_is_waited_for_once_and_counted_as_failing() {
    let (_held, silent) = blackhole();
    let quick = Ipv4Addr::new(10, 0, 0, 8);
    let forwarder = beaten_by(quick, Upstream::udp(silent), Duration::from_millis(600));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let mut late_since = Vec::new();
    for at in 0..5 {
        let name = format!("silent{at}.test");
        ask_one(&poller, &mut reactor, &forwarder, &name);
        assert_eq!((reactor.live(), reactor.late.len()), (0, 1));
        let late = reactor.slots[reactor.late[0]]
            .as_ref()
            .and_then(Slot::as_query)
            .unwrap();
        late_since.push(late.attempts[0].started);
    }
    late_since.dedup();
    assert_eq!(late_since.len(), 1, "다음 질의가 기다리던 답을 버렸습니다");
    run_late(&poller, &mut reactor);
    assert_eq!(counted(&forwarder, 0), (5, 0));
    assert_eq!(counted(&forwarder, 1), (0, 1));

    ask_one(&poller, &mut reactor, &forwarder, "again.test");
    assert_eq!(reactor.late.len(), 1);
    drop(reactor);
    assert!(forwarder.stat(1).await_late().is_some());
}

#[test]
fn an_attempt_left_late_by_a_timer_gets_a_timer_of_its_own() {
    let (_held, silent) = blackhole();
    let quick = Ipv4Addr::new(10, 0, 0, 8);
    let forwarder = beaten_by(quick, Upstream::udp(silent), Duration::from_secs(5));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("timer.test"), 1, Instant::now());
    let mut answered = Vec::new();
    poller
        .wait(&mut answered, Some(Duration::from_secs(5)))
        .unwrap();
    assert!(!answered.is_empty());

    let due = reactor.next_wake().unwrap();
    reactor.advance(&[], due);
    assert_eq!((reactor.done.len(), reactor.late.len()), (1, 1));
    assert!(reactor.next_wake().is_some_and(|at| at > due));
}

#[test]
fn a_query_goes_before_an_answer_nobody_waits_for() {
    let (_held, silent) = blackhole();
    let quick = Ipv4Addr::new(10, 0, 0, 8);
    let forwarder = beaten_by(quick, Upstream::udp(silent), Duration::from_secs(5));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.set_sockets(4);
    ask_one(&poller, &mut reactor, &forwarder, "room.test");
    assert_eq!(reactor.late.len(), 1);

    reactor.set_sockets(1);
    assert!(matches!(
        reactor.submit(&forwarder, &query("short.test"), 1, Instant::now()),
        Submit::Accepted
    ));
    assert!(
        reactor.late.is_empty(),
        "소켓이 모자란데 진 시도를 남겨 두었습니다"
    );
    assert_eq!(
        run(&poller, &mut reactor, 1, Duration::from_secs(5)).len(),
        1
    );
    assert!(
        reactor.late.is_empty(),
        "소켓이 모자란데 진 시도를 새로 남겼습니다"
    );
    assert_eq!(counted(&forwarder, 1), (0, 0));
    assert_eq!(reactor.free.len(), reactor.slots.len());
}

#[test]
fn the_parallel_strategy_asks_its_batch_at_once() {
    let (slow, _) = scripted_upstream(Duration::from_millis(800), |request| {
        answer_for(request, Ipv4Addr::new(10, 0, 0, 7))
    });
    let fast = mock_udp(Ipv4Addr::new(10, 0, 0, 8));
    let forwarder = forwarder(
        vec![Upstream::udp(slow), Upstream::udp(fast)],
        Strategy::Parallel,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let started = Instant::now();
    reactor.submit(&forwarder, &query("parallel.test"), 1, started);

    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 8)), 1)]
    );
    assert!(started.elapsed() < Duration::from_millis(600));
}
