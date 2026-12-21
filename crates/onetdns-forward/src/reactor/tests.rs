use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_proto::{RData, ResponseCode};

use crate::forwarder::Strategy;
use crate::source::{clear_response_source, take_response_source, ResponseSource};
use crate::testing::{answer_for, mock_udp, query, spawn_udp_tcp_upstream};
use crate::upstream::Upstream;

/// Drives the reactor on this thread until `want` queries have ended or `limit` has passed.
fn run(reactor: &mut ForwardReactor, want: usize, limit: Duration) -> Vec<Completion> {
    let until = Instant::now() + limit;
    let mut done = Vec::new();
    while done.len() < want && Instant::now() < until {
        let (mut fds, mut map) = (Vec::new(), Vec::new());
        reactor.collect_pollfds(&mut fds, &mut map);
        let wait = reactor
            .next_deadline_in(Instant::now())
            .map_or(50, onetdns_core::poll::poll_millis)
            .clamp(1, 50);
        // SAFETY: `fds` holds `fds.len()` initialized entries and outlives the call.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
        let now = Instant::now();
        reactor.pump(&fds, 0, &map, now, &mut done);
        reactor.on_tick(now, &mut done);
    }
    done
}

/// The token, the first A record and the upstream noted for an answer.
fn answer(completion: &Completion) -> (Token, Option<Ipv4Addr>, usize) {
    match completion {
        Completion::Answer(token, message, upstream) => {
            let address = message
                .answers
                .iter()
                .find_map(|record| match record.rdata {
                    RData::A(address) => Some(address),
                    _ => None,
                });
            (*token, address, *upstream)
        }
        Completion::Fail(token, error) => panic!("질의 {token} 실패: {error}"),
    }
}

fn forwarder(upstreams: Vec<Upstream>, strategy: Strategy) -> Arc<Forwarder> {
    Arc::new(Forwarder::with_upstreams(upstreams, Duration::from_secs(2)).with_strategy(strategy))
}

/// Answers nothing until `count` queries have arrived, then answers them all.
fn gathering_upstream(count: usize) -> SocketAddr {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        let mut buffer = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buffer) {
            if let Ok(request) = Message::parse(&buffer[..n]) {
                held.push((request, from));
            }
            if held.len() == count {
                for (request, from) in held.drain(..) {
                    let reply = answer_for(&request, Ipv4Addr::new(10, 0, 0, 1));
                    let _ = socket.send_to(&reply.try_encode().unwrap(), from);
                }
            }
        }
    });
    addr
}

/// Answers with `reply` after `delay`, counting the queries it got.
fn scripted_upstream(
    delay: Duration,
    reply: fn(&Message) -> Message,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = asked.clone();
    std::thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buffer) {
            let Ok(request) = Message::parse(&buffer[..n]) else {
                continue;
            };
            counter.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(delay);
            let _ = socket.send_to(&reply(&request).try_encode().unwrap(), from);
        }
    });
    (addr, asked)
}

fn servfail(request: &Message) -> Message {
    let mut reply = empty(request);
    reply.header.rcode = ResponseCode::ServFail.0;
    reply
}

/// NOERROR with no records, which is not final either.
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
    let mut reactor = ForwardReactor::default();
    let now = Instant::now();
    for token in 0..QUERIES as Token {
        let request = query(&format!("q{token}.gather.test"));
        assert!(matches!(
            reactor.submit(&forwarder, &request, token, now),
            Submit::Accepted
        ));
    }
    assert_eq!(reactor.live(), QUERIES);

    let done = run(&mut reactor, QUERIES, Duration::from_secs(3));
    let mut tokens: Vec<Token> = done.iter().map(|completion| answer(completion).0).collect();
    tokens.sort_unstable();
    assert_eq!(
        tokens,
        (0..QUERIES as Token).collect::<Vec<_>>(),
        "업스트림은 질의 {QUERIES}개가 모두 도착해야 답하므로, 하나씩 묻는 경로는 답을 받지 못합니다"
    );
    assert_eq!(reactor.live(), 0);
}

#[test]
fn identical_queries_ask_upstream_once() {
    let (upstream, asked) = scripted_upstream(Duration::from_millis(50), |request| {
        answer_for(request, Ipv4Addr::new(10, 0, 0, 2))
    });
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let mut reactor = ForwardReactor::default();
    let now = Instant::now();
    for (token, name) in [(1, "merge.test"), (2, "MERGE.test")] {
        assert!(matches!(
            reactor.submit(&forwarder, &query(name), token, now),
            Submit::Accepted
        ));
    }
    assert_eq!(
        reactor.live(),
        1,
        "대소문자만 다른 질의는 한 교환으로 합쳐야 합니다"
    );

    let done = run(&mut reactor, 2, Duration::from_secs(2));
    assert_eq!(done.len(), 2);
    for completion in &done {
        assert_eq!(answer(completion).1, Some(Ipv4Addr::new(10, 0, 0, 2)));
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

#[test]
fn a_servfail_moves_on_to_the_next_upstream() {
    let (failing, _) = scripted_upstream(Duration::ZERO, servfail);
    let good = mock_udp(Ipv4Addr::new(10, 0, 0, 3));
    let forwarder = forwarder(
        vec![Upstream::udp(failing), Upstream::udp(good)],
        Strategy::Sequential,
    );
    let mut reactor = ForwardReactor::default();
    reactor.submit(&forwarder, &query("failover.test"), 7, Instant::now());

    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(7, Some(Ipv4Addr::new(10, 0, 0, 3)), 1)]
    );
    let stats = forwarder.stats_handle().snapshot();
    assert_eq!((stats[0].ok, stats[0].fail), (0, 1));
    assert_eq!((stats[1].ok, stats[1].fail), (1, 0));
}

#[test]
fn a_silent_upstream_moves_on_after_its_share_of_the_time() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let good = mock_udp(Ipv4Addr::new(10, 0, 0, 4));
    let forwarder = forwarder(
        vec![
            Upstream::udp(silent.local_addr().unwrap()),
            Upstream::udp(good),
        ],
        Strategy::Sequential,
    );
    let mut reactor = ForwardReactor::default();
    let started = Instant::now();
    reactor.submit(&forwarder, &query("silent.test"), 1, started);

    let done = run(&mut reactor, 1, Duration::from_secs(3));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 4)), 1)]
    );
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_millis(1_800),
        "첫 업스트림이 전체 시간을 다 써서 다음 업스트림에 시간이 남지 않았습니다: {waited:?}"
    );
}

#[test]
/// The error from the middle upstream beats the empty answers around it, and both paths name the
/// upstream that gave it.
fn every_upstream_failing_gives_the_best_answer_like_the_blocking_path() {
    let upstreams = [empty, servfail, empty]
        .into_iter()
        .map(|reply| Upstream::udp(scripted_upstream(Duration::ZERO, reply).0))
        .collect();
    let forwarder = forwarder(upstreams, Strategy::Sequential);
    let mut reactor = ForwardReactor::default();
    reactor.submit(&forwarder, &query("servfail.test"), 3, Instant::now());

    let done = run(&mut reactor, 1, Duration::from_secs(2));
    let Some(Completion::Answer(3, message, 1)) = done.first() else {
        panic!("가장 나은 답과 그 답을 준 업스트림을 함께 돌려줘야 합니다");
    };
    assert_eq!(message.header.rcode, ResponseCode::ServFail.0);
    clear_response_source();
    let blocking = forwarder.resolve(&query("servfail.test")).unwrap();
    assert_eq!(blocking.header.rcode, message.header.rcode);
    let Some(ResponseSource::Label(label)) = take_response_source() else {
        panic!("blocking 경로가 가장 나은 답의 업스트림을 적지 않았습니다");
    };
    assert_eq!(&*label, forwarder.label(1));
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
    let mut reactor = ForwardReactor::default();
    reactor.submit(&forwarder, &query("truncated.test"), 1, Instant::now());

    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(9, 9, 9, 9)), 0)],
        "잘린 UDP 답 대신 TCP 로 다시 받은 답이 나가야 합니다"
    );
}

#[test]
fn a_datagram_from_another_address_is_not_the_answer() {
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
            std::thread::sleep(Duration::from_millis(20));
            let real = answer_for(&request, Ipv4Addr::new(10, 0, 0, 6));
            let _ = upstream.send_to(&real.try_encode().unwrap(), from);
        }
    });
    let forwarder = forwarder(vec![Upstream::udp(addr)], Strategy::Sequential);
    let mut reactor = ForwardReactor::default();
    reactor.submit(&forwarder, &query("forged.test"), 1, Instant::now());

    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 6)), 0)]
    );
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
    let mut reactor = ForwardReactor::default();
    let started = Instant::now();
    reactor.submit(&forwarder, &query("parallel.test"), 1, started);

    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 8)), 1)]
    );
    assert!(started.elapsed() < Duration::from_millis(600));
}

#[test]
fn a_forwarder_with_an_encrypted_upstream_is_not_taken() {
    let forwarder = forwarder(
        vec![
            Upstream::udp(SocketAddr::from(([127, 0, 0, 1], 53))),
            Upstream::dot(SocketAddr::from(([127, 0, 0, 1], 853)), "dns.test"),
        ],
        Strategy::Sequential,
    );
    let mut reactor = ForwardReactor::default();
    assert!(matches!(
        reactor.submit(&forwarder, &query("tls.test"), 1, Instant::now()),
        Submit::Rejected
    ));
    assert_eq!(reactor.live(), 0);
}
