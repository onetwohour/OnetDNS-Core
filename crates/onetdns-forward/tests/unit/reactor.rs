use super::*;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::test_sockets::udp_server;
use onetdns_proto::{RData, ResponseCode};
use onetdns_tls::TrustStore;

use crate::forwarder::Strategy;
use crate::source::{clear_response_source, take_response_source, ResponseSource};
use crate::testing::quic::{quic_upstream, slow_upstream, Act};
use crate::testing::tls::{
    doh_upstream, dot_upstream, stream_refusing_doh_upstream, DohReply, Script, TlsUpstream,
};
use crate::testing::{
    answer_for, answer_once, assert_port_free, mock_udp, query, spawn_udp_tcp_upstream,
};
use crate::upstream::Upstream;
use crate::Socks5Proxy;

/// Drives the reactor on this thread until `want` queries have ended or `limit` has passed.
fn run(reactor: &mut ForwardReactor, want: usize, limit: Duration) -> Vec<Completion> {
    let until = Instant::now() + limit;
    let mut ready = Vec::new();
    loop {
        let now = Instant::now();
        reactor.advance(&ready, now);
        if reactor.done.len() >= want || now >= until {
            return std::mem::take(&mut reactor.done);
        }
        let wake = reactor.next_wake().map_or(until, |at| at.min(until));
        let left = wake.saturating_duration_since(Instant::now());
        let poller = reactor.sockets.udp.poller;
        poller.wait(&mut ready, Some(left)).unwrap();
    }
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
        Completion::Retry(token) => panic!("질의 {token}을 동기 경로로 넘겼습니다"),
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

/// Answers with `reply` after `delay`, counting the queries it got.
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
    assert_eq!(run(&mut reactor, 2, Duration::from_secs(2)).len(), 2);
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
        let done = run(&mut reactor, fit as usize, Duration::from_secs(2));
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

    let done = run(&mut reactor, 2, Duration::from_secs(2));
    assert_eq!(done.len(), 2);
    for completion in &done {
        assert_eq!(answer(completion).1, Some(Ipv4Addr::new(10, 0, 0, 2)));
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1);

    // The first takes the slot of the exchange that ended.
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
fn an_answered_udp_try_lets_go_of_its_port() {
    let (upstream, asked) = answer_once(Ipv4Addr::new(10, 0, 0, 9));
    let forwarder = forwarder(vec![Upstream::udp(upstream)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("port.test"), 1, Instant::now());

    let done = run(&mut reactor, 1, Duration::from_secs(2));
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
        assert_eq!(run(&mut reactor, 1, Duration::from_secs(2)).len(), 1);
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

    let done = run(&mut reactor, 1, Duration::from_secs(3));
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
/// The error from the middle upstream beats the empty answers around it, and both paths name the
/// upstream that gave it.
fn every_upstream_failing_gives_the_best_answer_like_the_blocking_path() {
    let upstreams = [empty, servfail, empty]
        .into_iter()
        .map(|reply| Upstream::udp(scripted_upstream(Duration::ZERO, reply).0))
        .collect();
    let forwarder = forwarder(upstreams, Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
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
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("truncated.test"), 1, Instant::now());

    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(9, 9, 9, 9)), 0)],
        "잘린 UDP 답 대신 TCP 로 다시 받은 답이 나가야 합니다"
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
            other_name.questions = query("other.test").questions;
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

    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 6)), 0)]
    );
}

#[test]
/// Watched for what a socket is always ready for, or after its answer, it would end every wait.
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
    });
    let forwarder = forwarder(vec![Upstream::tcp(addr)], Strategy::Sequential);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("tcp.test"), 1, Instant::now());
    let (mut ready, mut waits) = (Vec::new(), 0);
    while reactor.done.is_empty() {
        let wake = reactor.next_wake().unwrap();
        let left = wake.saturating_duration_since(Instant::now());
        poller.wait(&mut ready, Some(left)).unwrap();
        reactor.advance(&ready, Instant::now());
        waits += 1;
    }
    let (_, address, _) = answer(&reactor.done[0]);
    assert_eq!(address, Some(Ipv4Addr::new(10, 0, 0, 9)));
    assert!(waits < 10, "답을 기다리는 동안 {waits}번 깨어났습니다");

    // The server has closed the connection, which is kept for the next query.
    let quiet = Duration::from_millis(100);
    poller.wait(&mut ready, Some(quiet)).unwrap();
    assert!(ready.is_empty(), "답을 받은 뒤에도 연결을 지켜봅니다");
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

    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 0, 8)), 1)]
    );
    assert!(started.elapsed() < Duration::from_millis(600));
}

fn encrypted_forwarder(
    upstream: Upstream,
    trust: &Arc<TrustStore>,
    timeout: Duration,
) -> Arc<Forwarder> {
    Arc::new(Forwarder::with_upstreams(vec![upstream], timeout).with_trust(trust.clone()))
}

fn asks_for(query: &Message, label: &str) -> bool {
    let name = query
        .questions
        .first()
        .map(|question| question.name.to_string());
    name.is_some_and(|name| name.starts_with(label))
}

/// Asks several queries at once. The upstream answers only once all of them have arrived, so a link
/// that asked one at a time would get no answer, and a connection per query would show in the
/// count. The idle link then carries one more query.
fn queries_share_one_connection(alpn: &'static [u8], upstream_at: fn(SocketAddr) -> Upstream) {
    const QUERIES: usize = 8;
    let address = Ipv4Addr::new(10, 0, 1, 1);
    let upstream = quic_upstream(alpn, "dns.test", move |query, arrival| {
        if arrival.queries < QUERIES {
            Act::Hold
        } else {
            Act::Answer(answer_for(query, address))
        }
    });
    let forwarder = encrypted_forwarder(
        upstream_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(2),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let now = Instant::now();
    for token in 0..QUERIES as Token {
        let request = query(&format!("q{token}.quic.test"));
        assert!(matches!(
            reactor.submit(&forwarder, &request, token, now),
            Submit::Accepted
        ));
    }
    let done = run(&mut reactor, QUERIES, Duration::from_secs(3));
    let mut tokens: Vec<Token> = done.iter().map(|completion| answer(completion).0).collect();
    tokens.sort_unstable();
    assert_eq!(tokens, (0..QUERIES as Token).collect::<Vec<_>>());

    reactor.submit(&forwarder, &query("later.quic.test"), 99, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(99, Some(address), 0)]
    );
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "질의마다 연결을 열었거나, 쉬던 연결을 다시 쓰지 않았습니다"
    );
}

#[test]
fn queries_to_a_doq_upstream_share_one_connection() {
    queries_share_one_connection(b"doq", |addr| Upstream::doq(addr, "dns.test"));
}

#[test]
fn queries_to_a_doh3_upstream_share_one_connection() {
    queries_share_one_connection(b"h3", |addr| Upstream::doh3(addr, "dns.test", "/dns-query"));
}

#[test]
/// The query is queued before the handshake, yet goes out only once the server's certificate is
/// verified; the rejection is reported to the server.
fn a_query_never_reaches_a_server_whose_certificate_fails() {
    let asked = Arc::new(AtomicUsize::new(0));
    let counter = asked.clone();
    let upstream = quic_upstream(b"doq", "dns.test", move |query, _| {
        counter.fetch_add(1, Ordering::Relaxed);
        Act::Answer(answer_for(query, Ipv4Addr::new(10, 0, 1, 2)))
    });
    let forwarder = encrypted_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &Arc::new(TrustStore::empty()),
        Duration::from_secs(2),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("untrusted.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(3));
    assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "인증서를 검증하지 못한 서버에 질의가 나갔습니다"
    );
    let close = upstream
        .closes
        .recv_timeout(Duration::from_secs(5))
        .expect("클라이언트가 거부 사유를 서버에 보내지 않았습니다");
    assert_eq!(
        close.error_code,
        0x100 + 48,
        "unknown_ca 경고를 담은 CRYPTO_ERROR 여야 합니다"
    );
}

#[test]
/// A connection kept idle can die without a word. The query that finds it silent is asked once more
/// on a new connection, well before its deadline.
fn a_link_that_died_while_idle_is_asked_again_on_a_new_one() {
    let address = Ipv4Addr::new(10, 0, 1, 3);
    let upstream = quic_upstream(b"doq", "dns.test", move |query, arrival| {
        let answer = answer_for(query, address);
        if arrival.connection == 1 {
            Act::AnswerAndVanish(answer)
        } else {
            Act::Answer(answer)
        }
    });
    let forwarder = encrypted_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(3),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("first.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );

    let started = Instant::now();
    reactor.submit(&forwarder, &query("second.test"), 2, started);
    let done = run(&mut reactor, 1, Duration::from_secs(4));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(2, Some(address), 0)]
    );
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(2),
        "죽은 연결에서 질의 시간을 다 썼습니다: {waited:?}"
    );
}

#[test]
/// Otherwise a connection past its idle deadline would hold its socket until the next query to that
/// server, and forever once the server leaves the config.
fn an_idle_link_keeps_its_timers() {
    let address = Ipv4Addr::new(10, 0, 1, 8);
    let upstream = quic_upstream(b"doq", "dns.test", move |query, _| {
        Act::Answer(answer_for(query, address))
    });
    let forwarder = encrypted_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(2),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("idle.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );
    let past_its_deadline = Instant::now() + Duration::from_secs(60 * 60);
    reactor.advance(&[], past_its_deadline);
    assert_eq!(
        reactor.next_wake(),
        None,
        "쉬는 시한이 지난 연결을 닫지 않았습니다"
    );
}

#[test]
/// A DoH3 server going away names the first request it will not process. That query is asked again
/// at once on a new connection; on the old one it would wait for an answer that never comes.
fn a_query_refused_by_goaway_is_asked_again_at_once() {
    let address = Ipv4Addr::new(10, 0, 1, 4);
    let upstream = quic_upstream(b"h3", "dns.test", move |query, arrival| {
        if arrival.queries < 2 {
            Act::Hold
        } else if arrival.connection == 1 && asks_for(query, "refused") {
            Act::Refuse
        } else {
            Act::Answer(answer_for(query, address))
        }
    });
    let forwarder = encrypted_forwarder(
        Upstream::doh3(upstream.addr, "dns.test", "/dns-query"),
        &upstream.trust,
        Duration::from_secs(3),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let now = Instant::now();
    reactor.submit(&forwarder, &query("kept.test"), 1, now);
    reactor.submit(&forwarder, &query("refused.test"), 2, now);
    let done = run(&mut reactor, 2, Duration::from_secs(3));
    let mut answered = done.iter().map(answer).collect::<Vec<_>>();
    answered.sort_unstable();
    assert_eq!(answered, [(1, Some(address), 0), (2, Some(address), 0)]);
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
    let close = upstream
        .closes
        .recv_timeout(Duration::from_secs(5))
        .expect("버린 연결이 서버에 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x100, None));
}

#[test]
fn a_query_that_times_out_is_called_back_and_leaves_the_link_up() {
    let address = Ipv4Addr::new(10, 0, 1, 5);
    let upstream = quic_upstream(b"doq", "dns.test", move |query, arrival| {
        if asks_for(query, "held") && arrival.queries < 3 {
            Act::Hold
        } else {
            Act::Answer(answer_for(query, address))
        }
    });
    let doq = || Upstream::doq(upstream.addr, "dns.test");
    let patient = encrypted_forwarder(doq(), &upstream.trust, Duration::from_secs(2));
    let hasty = encrypted_forwarder(doq(), &upstream.trust, Duration::from_millis(400));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&patient, &query("warm.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );

    reactor.submit(&hasty, &query("held.test"), 2, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert!(
        matches!(done.as_slice(), [Completion::Fail(2, _)]),
        "답이 없는 질의는 시간이 다 되면 실패해야 합니다"
    );

    reactor.submit(&patient, &query("after.test"), 3, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(3, Some(address), 0)]
    );
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "시간이 다 된 질의 하나 때문에 연결을 버렸습니다"
    );
    assert_eq!(
        upstream.unwanted.load(Ordering::Relaxed),
        1,
        "시간이 다 된 질의를 서버에 취소하지 않았습니다"
    );
}

#[test]
/// The server acknowledges the PINGs sent while it is slow, so the link waits for the answer.
fn a_slow_answer_arrives_on_the_link_that_asked() {
    let address = Ipv4Addr::new(10, 0, 1, 10);
    let upstream = slow_upstream(b"doq", address);
    let forwarder = encrypted_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(4),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("slow.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "느리게 답하는 서버의 연결을 버렸습니다"
    );
}

#[test]
/// The server acknowledges the query and goes away. With nothing left in flight, only a PING it
/// never acknowledges shows it gone before the deadline.
fn a_server_gone_after_acknowledging_fails_its_query_early() {
    let upstream = quic_upstream(b"doq", "dns.test", |_, _| Act::Vanish);
    let forwarder = encrypted_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(4),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let started = Instant::now();
    reactor.submit(&forwarder, &query("gone.test"), 1, started);
    let done = run(&mut reactor, 1, Duration::from_secs(5));
    assert!(
        matches!(done.as_slice(), [Completion::Fail(1, _)]),
        "답이 없는 질의는 실패해야 합니다"
    );
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(2),
        "사라진 서버를 데드라인까지 기다렸습니다: {waited:?}"
    );
}

#[test]
/// A status is the server's answer to that request alone, and so is a reset of its stream.
fn a_request_a_doh3_server_fails_leaves_the_link_up() {
    let address = Ipv4Addr::new(10, 0, 1, 9);
    let upstream = quic_upstream(b"h3", "dns.test", move |query, _| {
        if asks_for(query, "busy") {
            Act::Page(b"503", Vec::new())
        } else if asks_for(query, "reset") {
            Act::Reset
        } else {
            Act::Answer(answer_for(query, address))
        }
    });
    let forwarder = encrypted_forwarder(
        Upstream::doh3(upstream.addr, "dns.test", "/dns-query"),
        &upstream.trust,
        Duration::from_secs(2),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for name in ["busy.test", "reset.test"] {
        reactor.submit(&forwarder, &query(name), 1, Instant::now());
        let done = run(&mut reactor, 1, Duration::from_secs(2));
        assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    }

    reactor.submit(&forwarder, &query("after.test"), 2, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(2, Some(address), 0)]
    );
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "질의 하나 때문에 연결을 버렸습니다"
    );
}

#[test]
/// An answer to another question means nothing on that connection can be trusted.
fn a_wrong_answer_closes_the_link_with_a_protocol_error() {
    let upstream = quic_upstream(b"doq", "dns.test", |query, _| {
        let mut answer = answer_for(query, Ipv4Addr::new(10, 0, 1, 6));
        answer.questions = crate::testing::query("other.test").questions;
        Act::Answer(answer)
    });
    let forwarder = encrypted_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(2),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("asked.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    let close = upstream
        .closes
        .recv_timeout(Duration::from_secs(5))
        .expect("클라이언트가 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x2, None));
}

#[test]
fn an_unreachable_quic_upstream_moves_on_after_its_share_of_the_time() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let good = mock_udp(Ipv4Addr::new(10, 0, 1, 7));
    let forwarder = forwarder(
        vec![
            Upstream::doq(silent.local_addr().unwrap(), "dns.test"),
            Upstream::udp(good),
        ],
        Strategy::Sequential,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let started = Instant::now();
    reactor.submit(&forwarder, &query("unreachable.test"), 1, started);

    let done = run(&mut reactor, 1, Duration::from_secs(3));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 1, 7)), 1)]
    );
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_millis(1_800),
        "닿지 않는 업스트림이 전체 시간을 다 썼습니다: {waited:?}"
    );
}

#[test]
/// The check may fetch over the network, which would stall every query on the reactor's thread.
fn a_policy_that_checks_revocation_keeps_quic_upstreams_on_the_blocking_path() {
    let forwarder = forwarder(
        vec![Upstream::doq(
            SocketAddr::from(([127, 0, 0, 1], 853)),
            "dns.test",
        )],
        Strategy::Sequential,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    crate::trust::set_revocation_hook(Box::new(|_, _| Ok(())));
    let submitted = reactor.submit(&forwarder, &query("revocation.test"), 1, Instant::now());
    crate::trust::clear_revocation_hook();
    assert!(matches!(submitted, Submit::Rejected));
    assert_eq!(reactor.live(), 0);
}

#[test]
/// The policy arrives while the query waits on a plain upstream, so the QUIC upstream after it is
/// left to the blocking path, which runs the check.
fn a_query_whose_next_upstream_needs_a_revocation_check_goes_to_the_blocking_path() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let forwarder = forwarder(
        vec![
            Upstream::udp(silent.local_addr().unwrap()),
            Upstream::doq(SocketAddr::from(([127, 0, 0, 1], 853)), "dns.test"),
        ],
        Strategy::Sequential,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let submitted = reactor.submit(&forwarder, &query("handoff.test"), 1, Instant::now());
    assert!(matches!(submitted, Submit::Accepted));
    crate::trust::set_revocation_hook(Box::new(|_, _| Ok(())));
    let done = run(&mut reactor, 1, Duration::from_secs(3));
    crate::trust::clear_revocation_hook();
    assert!(
        matches!(done.as_slice(), [Completion::Retry(1)]),
        "폐기 확인이 필요한 업스트림을 리액터가 물었습니다"
    );
    assert_eq!(reactor.live(), 0);
}

#[test]
fn a_forwarder_with_an_upstream_behind_a_proxy_is_not_taken() {
    let proxy = Arc::new(Socks5Proxy::new(SocketAddr::from(([127, 0, 0, 1], 1080))));
    let forwarder = forwarder(
        vec![
            Upstream::udp(SocketAddr::from(([127, 0, 0, 1], 53))),
            Upstream::doh_via(proxy, "dns.test", 443, "dns.test", "/dns-query"),
        ],
        Strategy::Sequential,
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    assert!(matches!(
        reactor.submit(&forwarder, &query("https.test"), 1, Instant::now()),
        Submit::Rejected
    ));
    assert_eq!(reactor.live(), 0);
}

fn doh_at(addr: SocketAddr) -> Upstream {
    Upstream::doh(addr, "dns.test", "/dns-query")
}

/// A DoH upstream that answers each query with an A record of `address`.
fn answering_doh_upstream(address: Ipv4Addr) -> TlsUpstream {
    doh_upstream(move |query| DohReply::Answer(answer_for(query, address)))
}

#[test]
/// HTTP/2 carries each query on a stream of its own, so all of them ride the one connection.
fn queries_to_a_doh_upstream_share_one_connection() {
    const QUERIES: usize = 8;
    let address = Ipv4Addr::new(10, 0, 3, 1);
    let upstream = answering_doh_upstream(address);
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let now = Instant::now();
    for token in 0..QUERIES as Token {
        let name = format!("q{token}.doh.test");
        let submitted = reactor.submit(&forwarder, &query(&name), token, now);
        assert!(matches!(submitted, Submit::Accepted));
    }
    let done = run(&mut reactor, QUERIES, Duration::from_secs(5));
    let mut answers: Vec<_> = done.iter().map(answer).collect();
    answers.sort_unstable_by_key(|(token, ..)| *token);
    let expected: Vec<_> = (0..QUERIES as Token)
        .map(|token| (token, Some(address), 0))
        .collect();
    assert_eq!(answers, expected);

    reactor.submit(&forwarder, &query("later.doh.test"), 99, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(99, Some(address), 0)]
    );
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "질의마다 연결을 열었거나, 쉬던 연결을 다시 쓰지 않았습니다"
    );
}

#[test]
/// A kept connection whose server hung acknowledges no PING, so the query goes out again on a new
/// one once the connection has been silent past its limit, well before the query's deadline.
fn a_kept_doh_connection_that_went_silent_gives_way_to_a_new_one() {
    let address = Ipv4Addr::new(10, 0, 3, 2);
    let upstream = doh_upstream(move |query| DohReply::LastAnswer(answer_for(query, address)));
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("first.test"), 1, Instant::now());
    let first = run(&mut reactor, 1, Duration::from_secs(5));
    reactor.submit(&forwarder, &query("second.test"), 2, Instant::now());
    let second = run(&mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        first.iter().chain(&second).map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0), (2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
/// The server here works on one request at a time. It acknowledges the PING ahead of the slow query
/// before it works on the query, and the query behind, which it cannot answer sooner, does not
/// check the link: both answers come on the link that asked, though each takes longer than a hung
/// server is given.
fn the_query_behind_a_slow_doh_answer_waits_its_turn() {
    let address = Ipv4Addr::new(10, 0, 3, 6);
    let upstream = doh_upstream(move |query| {
        if asks_for(query, "slow") {
            std::thread::sleep(Duration::from_millis(800));
        }
        DohReply::Answer(answer_for(query, address))
    });
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("first.test"), 1, Instant::now());
    let mut done = run(&mut reactor, 1, Duration::from_secs(5));
    reactor.submit(&forwarder, &query("slow.test"), 2, Instant::now());
    // Long enough for the PING to be acknowledged, so the query behind sends one of its own if it
    // checks the link.
    assert!(run(&mut reactor, 1, Duration::from_millis(100)).is_empty());
    reactor.submit(&forwarder, &query("behind.test"), 3, Instant::now());
    done.extend(run(&mut reactor, 2, Duration::from_secs(5)));
    let mut answers: Vec<_> = done.iter().map(answer).collect();
    answers.sort_unstable_by_key(|(token, ..)| *token);
    assert_eq!(
        answers,
        [
            (1, Some(address), 0),
            (2, Some(address), 0),
            (3, Some(address), 0)
        ]
    );
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "서버가 답하는 중인 링크를 버리고 새 연결로 다시 물었습니다"
    );
}

#[test]
/// The server is stuck on one query and answers nothing behind it. The query behind gives the link
/// up once it has heard nothing for its whole time, so the one after it asks again on a new
/// connection rather than waiting out its time too.
fn a_doh_link_silent_for_a_whole_try_gives_way_to_a_new_one() {
    let address = Ipv4Addr::new(10, 0, 3, 7);
    let upstream = doh_upstream(move |query| {
        if asks_for(query, "stuck") {
            std::thread::sleep(Duration::from_secs(3));
        }
        DohReply::Answer(answer_for(query, address))
    });
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(1),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("first.test"), 1, Instant::now());
    let first = run(&mut reactor, 1, Duration::from_secs(1));
    reactor.submit(&forwarder, &query("stuck.test"), 2, Instant::now());
    // The server acknowledges the PING ahead of the stuck query, so what is sent after this hears
    // nothing more.
    assert!(run(&mut reactor, 1, Duration::from_millis(100)).is_empty());
    reactor.submit(&forwarder, &query("behind.test"), 3, Instant::now());
    assert!(run(&mut reactor, 1, Duration::from_millis(300)).is_empty());
    reactor.submit(&forwarder, &query("after.test"), 4, Instant::now());
    let rest = run(&mut reactor, 3, Duration::from_secs(2));
    let answered: Vec<_> = first
        .iter()
        .chain(&rest)
        .filter(|completion| matches!(completion, Completion::Answer(..)))
        .map(answer)
        .collect();
    assert_eq!(answered, [(1, Some(address), 0), (4, Some(address), 0)]);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
/// REFUSED_STREAM leaves its connection up, and the connection would refuse the query again, so it
/// is asked again on a new one.
fn a_query_refused_on_its_stream_is_asked_again_on_a_new_link() {
    let address = Ipv4Addr::new(10, 0, 3, 9);
    let upstream = stream_refusing_doh_upstream(address);
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("refused.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
/// The status answers that query alone, so the connection carries the next one.
fn a_doh_error_status_fails_only_that_query() {
    let address = Ipv4Addr::new(10, 0, 3, 3);
    let upstream = doh_upstream(move |query| {
        if asks_for(query, "busy") {
            DohReply::Status("503")
        } else {
            DohReply::Answer(answer_for(query, address))
        }
    });
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("busy.test"), 1, Instant::now());
    let first = run(&mut reactor, 1, Duration::from_secs(5));
    reactor.submit(&forwarder, &query("next.test"), 2, Instant::now());
    let second = run(&mut reactor, 1, Duration::from_secs(5));
    assert!(
        matches!(first.as_slice(), [Completion::Fail(1, _)]),
        "오류 상태를 답으로 받아들였습니다"
    );
    assert_eq!(
        second.iter().map(answer).collect::<Vec<_>>(),
        [(2, Some(address), 0)]
    );
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "오류 상태를 받은 연결을 버리고 새로 맺었습니다"
    );
}

#[test]
/// RFC 7766 lets a server answer the queries on a connection in any order, so each answer finds
/// its query by ID.
fn dot_queries_share_a_connection_and_take_their_answers_in_any_order() {
    const QUERIES: usize = 4;
    let address = Ipv4Addr::new(10, 0, 2, 1);
    let upstream = dot_upstream(address, Script::Reversed(QUERIES));
    let forwarder = encrypted_forwarder(
        Upstream::dot(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let now = Instant::now();
    for token in 0..QUERIES as Token {
        let name = format!("q{token}.order.test");
        let submitted = reactor.submit(&forwarder, &query(&name), token, now);
        assert!(matches!(submitted, Submit::Accepted));
    }
    let done = run(&mut reactor, QUERIES, Duration::from_secs(5));
    let mut answers: Vec<_> = done.iter().map(answer).collect();
    answers.sort_unstable_by_key(|(token, ..)| *token);
    let expected: Vec<_> = (0..QUERIES as Token)
        .map(|token| (token, Some(address), 0))
        .collect();
    assert_eq!(answers, expected);
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "질의마다 연결을 새로 열었습니다"
    );
}

#[test]
/// A query that left still gets its answer on the connection; here it comes after the next one's.
fn a_late_dot_answer_to_a_query_that_left_is_not_taken_for_the_next() {
    let address = Ipv4Addr::new(10, 0, 2, 7);
    let upstream = dot_upstream(address, Script::Reversed(2));
    let forwarder = encrypted_forwarder(
        Upstream::dot(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_millis(500),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("left.test"), 1, Instant::now());
    let first = run(&mut reactor, 1, Duration::from_secs(2));
    reactor.submit(&forwarder, &query("next.test"), 2, Instant::now());
    let second = run(&mut reactor, 1, Duration::from_secs(2));
    assert!(matches!(first.as_slice(), [Completion::Fail(1, _)]));
    assert_eq!(
        second.iter().map(answer).collect::<Vec<_>>(),
        [(2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 1);
}

/// The check may wait on the network, so the thread that makes the connection runs it and the
/// reactor still takes the query.
fn certificate_checked_off_the_reactor_thread(
    upstream: TlsUpstream,
    at: fn(SocketAddr) -> Upstream,
    address: Ipv4Addr,
) {
    let forwarder = encrypted_forwarder(at(upstream.addr), &upstream.trust, Duration::from_secs(5));
    let reactor_thread = std::thread::current().id();
    let checks = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = checks.clone();
    crate::trust::set_revocation_hook(Box::new(move |_, host| {
        let on = std::thread::current().id();
        seen.lock()
            .unwrap()
            .push((host.to_string(), on != reactor_thread));
        Ok(())
    }));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let submitted = reactor.submit(&forwarder, &query("checked.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(5));
    crate::trust::clear_revocation_hook();
    assert!(matches!(submitted, Submit::Accepted));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );
    assert_eq!(*checks.lock().unwrap(), [("dns.test".to_string(), true)]);
}

#[test]
fn a_dot_connection_has_its_certificate_checked_off_the_reactor_thread() {
    let address = Ipv4Addr::new(10, 0, 2, 2);
    let upstream = dot_upstream(address, Script::Each);
    certificate_checked_off_the_reactor_thread(
        upstream,
        |addr| Upstream::dot(addr, "dns.test"),
        address,
    );
}

#[test]
fn a_doh_connection_has_its_certificate_checked_off_the_reactor_thread() {
    let address = Ipv4Addr::new(10, 0, 3, 4);
    certificate_checked_off_the_reactor_thread(answering_doh_upstream(address), doh_at, address);
}

#[test]
/// Closing TCP without an alert would leave the server unable to tell a rejection from a cut.
fn a_dot_certificate_the_revocation_check_rejects_fails_the_query_and_tells_the_server() {
    let (addr, trust, reads) = crate::testing::tls_first_read_recorder(b"dot");
    let forwarder = encrypted_forwarder(
        Upstream::dot(addr, "dns.test"),
        &trust,
        Duration::from_secs(5),
    );
    crate::trust::set_revocation_hook(Box::new(|_, _| Err("폐기됨".to_string())));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("revoked.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(5));
    crate::trust::clear_revocation_hook();
    assert!(
        matches!(done.as_slice(), [Completion::Fail(1, _)]),
        "폐기 확인이 거부한 서버의 답을 받아들였습니다"
    );
    let read = reads
        .recv_timeout(Duration::from_secs(10))
        .expect("서버가 핸드셰이크를 마치지 못했습니다");
    assert_eq!(
        read,
        Err(onetdns_tls::TlsError::PeerAlert {
            level: 2,
            description: 46
        }),
        "certificate_unknown 치명 경고가 아닙니다"
    );
}

#[test]
fn a_dot_record_that_does_not_open_is_answered_with_an_alert() {
    let upstream = dot_upstream(Ipv4Addr::new(10, 0, 2, 8), Script::Forges);
    let forwarder = encrypted_forwarder(
        Upstream::dot(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("forged.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(5));
    assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    let told = upstream.over.recv_timeout(Duration::from_secs(10));
    told.expect("서버가 경고를 받지 못했습니다");
}

#[test]
/// TLS cannot ask a server whether it is there, so a kept connection that stays silent past its
/// limit is taken for dead and the query goes out again on a new one, before its deadline.
fn a_kept_dot_connection_that_went_silent_gives_way_to_a_new_one() {
    let address = Ipv4Addr::new(10, 0, 2, 3);
    let upstream = dot_upstream(address, Script::FirstOnly);
    let forwarder = encrypted_forwarder(
        Upstream::dot(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("first.test"), 1, Instant::now());
    let first = run(&mut reactor, 1, Duration::from_secs(5));
    reactor.submit(&forwarder, &query("second.test"), 2, Instant::now());
    let second = run(&mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        first.iter().chain(&second).map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0), (2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

/// Servers end idle connections. The link closes its end then, or it would hold its socket until
/// the next query to that server, which goes on a new connection that resumes the session.
fn ended_connection_is_replaced_by_a_resumed_one(
    upstream: TlsUpstream,
    at: fn(SocketAddr) -> Upstream,
    address: Ipv4Addr,
) {
    let forwarder = encrypted_forwarder(at(upstream.addr), &upstream.trust, Duration::from_secs(5));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("before.test"), 1, Instant::now());
    let first = run(&mut reactor, 1, Duration::from_secs(5));
    let closed = (0..100).any(|_| {
        run(&mut reactor, 1, Duration::from_millis(50));
        upstream.over.try_recv().is_ok()
    });
    assert!(closed, "서버가 끝낸 연결의 소켓을 쥐고 있습니다");
    reactor.submit(&forwarder, &query("after.test"), 2, Instant::now());
    let second = run(&mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        first.iter().chain(&second).map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0), (2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
    assert_eq!(
        upstream.signatures.load(Ordering::Relaxed),
        1,
        "새 연결이 세션을 재개하지 않고 핸드셰이크를 처음부터 했습니다"
    );
}

#[test]
fn a_dot_connection_the_server_ended_is_replaced_by_a_resumed_one() {
    let address = Ipv4Addr::new(10, 0, 2, 4);
    ended_connection_is_replaced_by_a_resumed_one(
        dot_upstream(address, Script::Ends),
        |addr| Upstream::dot(addr, "dns.test"),
        address,
    );
}

#[test]
fn a_doh_connection_the_server_ended_is_replaced_by_a_resumed_one() {
    let address = Ipv4Addr::new(10, 0, 3, 5);
    ended_connection_is_replaced_by_a_resumed_one(
        doh_upstream(move |query| DohReply::Ends(answer_for(query, address))),
        doh_at,
        address,
    );
}

#[test]
fn a_dot_upstream_that_fails_its_handshake_moves_the_walk_on() {
    let upstream = dot_upstream(Ipv4Addr::new(10, 0, 2, 5), Script::Each);
    let good = mock_udp(Ipv4Addr::new(10, 0, 2, 6));
    let forwarder = Arc::new(
        Forwarder::with_upstreams(
            vec![
                Upstream::dot(upstream.addr, "dns.test"),
                Upstream::udp(good),
            ],
            Duration::from_secs(4),
        )
        .with_trust(Arc::new(TrustStore::empty())),
    );
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let started = Instant::now();
    reactor.submit(&forwarder, &query("untrusted.test"), 1, started);
    let done = run(&mut reactor, 1, Duration::from_secs(4));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 2, 6)), 1)]
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "실패한 핸드셰이크를 시도 시간이 끝날 때까지 기다렸습니다"
    );
}
