use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_proto::{RData, ResponseCode};
use onetdns_tls::TrustStore;

use crate::forwarder::Strategy;
use crate::source::{clear_response_source, take_response_source, ResponseSource};
use crate::testing::quic::{quic_upstream, slow_upstream, Act};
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

fn quic_forwarder(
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
    let forwarder = quic_forwarder(
        upstream_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(2),
    );
    let mut reactor = ForwardReactor::default();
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
    let forwarder = quic_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &Arc::new(TrustStore::empty()),
        Duration::from_secs(2),
    );
    let mut reactor = ForwardReactor::default();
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
    let forwarder = quic_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(3),
    );
    let mut reactor = ForwardReactor::default();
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
/// Otherwise a connection its server closed, or one past its idle deadline, would hold its socket
/// until the next query to that server, and forever once the server leaves the config.
fn an_idle_link_stays_polled_and_keeps_its_timers() {
    let address = Ipv4Addr::new(10, 0, 1, 8);
    let upstream = quic_upstream(b"doq", "dns.test", move |query, _| {
        Act::Answer(answer_for(query, address))
    });
    let forwarder = quic_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(2),
    );
    let mut reactor = ForwardReactor::default();
    reactor.submit(&forwarder, &query("idle.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );
    let (mut fds, mut map) = (Vec::new(), Vec::new());
    reactor.collect_pollfds(&mut fds, &mut map);
    assert_eq!(fds.len(), 1, "쉬는 연결의 소켓을 poll 하지 않습니다");
    assert!(
        reactor.next_deadline_in(Instant::now()).is_some(),
        "쉬는 연결의 타이머를 돌리지 않습니다"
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
    let forwarder = quic_forwarder(
        Upstream::doh3(upstream.addr, "dns.test", "/dns-query"),
        &upstream.trust,
        Duration::from_secs(3),
    );
    let mut reactor = ForwardReactor::default();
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
/// The query is cancelled on its own stream; the connection stays up for the next one.
fn a_query_that_times_out_leaves_the_link_up() {
    let address = Ipv4Addr::new(10, 0, 1, 5);
    let upstream = quic_upstream(b"doq", "dns.test", move |query, _| {
        if asks_for(query, "held") {
            Act::Hold
        } else {
            Act::Answer(answer_for(query, address))
        }
    });
    let doq = || Upstream::doq(upstream.addr, "dns.test");
    let patient = quic_forwarder(doq(), &upstream.trust, Duration::from_secs(2));
    let hasty = quic_forwarder(doq(), &upstream.trust, Duration::from_millis(400));
    let mut reactor = ForwardReactor::default();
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
}

#[test]
/// The server acknowledges the PINGs sent while it is slow, so the link waits for the answer.
fn a_slow_answer_arrives_on_the_link_that_asked() {
    let address = Ipv4Addr::new(10, 0, 1, 10);
    let upstream = slow_upstream(b"doq", address);
    let forwarder = quic_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(4),
    );
    let mut reactor = ForwardReactor::default();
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
    let forwarder = quic_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(4),
    );
    let mut reactor = ForwardReactor::default();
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
/// A status is the server's answer to that request alone.
fn a_doh3_error_status_fails_only_that_query() {
    let address = Ipv4Addr::new(10, 0, 1, 9);
    let upstream = quic_upstream(b"h3", "dns.test", move |query, _| {
        if asks_for(query, "busy") {
            Act::Status(b"503")
        } else {
            Act::Answer(answer_for(query, address))
        }
    });
    let forwarder = quic_forwarder(
        Upstream::doh3(upstream.addr, "dns.test", "/dns-query"),
        &upstream.trust,
        Duration::from_secs(2),
    );
    let mut reactor = ForwardReactor::default();
    reactor.submit(&forwarder, &query("busy.test"), 1, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));

    reactor.submit(&forwarder, &query("after.test"), 2, Instant::now());
    let done = run(&mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(2, Some(address), 0)]
    );
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "오류 상태 하나 때문에 연결을 버렸습니다"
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
    let forwarder = quic_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(2),
    );
    let mut reactor = ForwardReactor::default();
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
    let mut reactor = ForwardReactor::default();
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
    let mut reactor = ForwardReactor::default();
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
    let mut reactor = ForwardReactor::default();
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
fn a_forwarder_with_a_dot_upstream_is_not_taken() {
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
