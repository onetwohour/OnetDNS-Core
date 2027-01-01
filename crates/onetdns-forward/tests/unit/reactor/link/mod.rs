mod doh;
mod dot;
mod resting;
mod sharing;

use super::*;

use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_core::test_time::wait_until;
use onetdns_proto::Message;
use onetdns_tls::TrustStore;

use crate::forwarder::{Forwarder, Strategy};
use crate::reactor::{Completion, ForwardReactor, Submit, Token};
use crate::testing::proxy::relay;
use crate::testing::quic::{quic_upstream, slow_upstream, Act};
use crate::testing::reactor::{answer, forwarder, run};
use crate::testing::tls::{
    doh_upstream, dot_upstream, stream_refusing_doh_upstream, DohReply, Script, TlsUpstream,
};
use crate::testing::{
    answer_for, mock_udp, query, spawn_tcp_answerer, tcp_upstream, AfterAnswer, TcpReply,
};
use crate::upstream::Upstream;

fn encrypted_forwarder(
    upstream: Upstream,
    trust: &Arc<TrustStore>,
    timeout: Duration,
) -> Arc<Forwarder> {
    Arc::new(Forwarder::with_upstreams(vec![upstream], timeout).with_trust(trust.clone()))
}

fn asks_for(query: &Message, label: &str) -> bool {
    let name = query
        .question
        .as_ref()
        .map(|question| question.name.to_string());
    name.is_some_and(|name| name.starts_with(label))
}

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
    let done = run(&poller, &mut reactor, QUERIES, Duration::from_secs(3));
    let mut tokens: Vec<Token> = done.iter().map(|completion| answer(completion).0).collect();
    tokens.sort_unstable();
    assert_eq!(tokens, (0..QUERIES as Token).collect::<Vec<_>>());

    reactor.submit(&forwarder, &query("later.quic.test"), 99, Instant::now());
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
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
    queries_share_one_connection(b"doq", doq_at);
}

#[test]
fn queries_to_a_doh3_upstream_share_one_connection() {
    queries_share_one_connection(b"h3", |addr| Upstream::doh3(addr, "dns.test", "/dns-query"));
}

#[test]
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(3));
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );

    let started = Instant::now();
    reactor.submit(&forwarder, &query("second.test"), 2, started);
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(4));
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );
    let mut now = Instant::now();
    wait_until(
        "쉬는 시한이 지난 연결을 닫지 않았습니다",
        || {
            now += Duration::from_secs(60 * 60);
            reactor.advance(&[], now);
            reactor.next_wake().is_none()
        },
    );
}

#[test]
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
    let done = run(&poller, &mut reactor, 2, Duration::from_secs(3));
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
        if asks_for(query, "held") && arrival.queries < 4 {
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
    for warm in ["warm.test", "measured.test"] {
        reactor.submit(&patient, &query(warm), 1, Instant::now());
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
        assert_eq!(
            done.iter().map(answer).collect::<Vec<_>>(),
            [(1, Some(address), 0)]
        );
    }

    reactor.submit(&hasty, &query("held.test"), 2, Instant::now());
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    assert!(
        matches!(done.as_slice(), [Completion::Fail(2, _)]),
        "답이 없는 질의는 시간이 다 되면 실패해야 합니다"
    );

    reactor.submit(&patient, &query("after.test"), 3, Instant::now());
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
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
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
        assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    }

    reactor.submit(&forwarder, &query("after.test"), 2, Instant::now());
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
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
fn a_wrong_answer_closes_the_link_with_a_protocol_error() {
    let spoiled: [fn(&mut Message); 2] = [
        |answer| answer.question = query("other.test").question,
        |answer| answer.header.id = 7,
    ];
    for spoil in spoiled {
        let upstream = quic_upstream(b"doq", "dns.test", move |query, _| {
            let mut answer = answer_for(query, Ipv4Addr::new(10, 0, 1, 6));
            spoil(&mut answer);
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
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
        assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
        let close = upstream
            .closes
            .recv_timeout(Duration::from_secs(5))
            .expect("클라이언트가 종료를 알리지 않았습니다");
        assert_eq!((close.error_code, close.frame_type), (0x2, None));
    }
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

    let done = run(&poller, &mut reactor, 1, Duration::from_secs(3));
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

fn dot_at(addr: SocketAddr) -> Upstream {
    Upstream::dot(addr, "dns.test")
}

fn doq_at(addr: SocketAddr) -> Upstream {
    Upstream::doq(addr, "dns.test")
}

fn doh3_at(addr: SocketAddr) -> Upstream {
    Upstream::doh3(addr, "dns.test", "/dns-query")
}

fn doh_at(addr: SocketAddr) -> Upstream {
    Upstream::doh(addr, "dns.test", "/dns-query")
}

fn answering_doh_upstream(address: Ipv4Addr) -> TlsUpstream {
    doh_upstream(move |query| DohReply::Answer(answer_for(query, address)))
}

#[test]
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
    let done = run(&poller, &mut reactor, QUERIES, Duration::from_secs(5));
    let mut answers: Vec<_> = done.iter().map(answer).collect();
    answers.sort_unstable_by_key(|(token, ..)| *token);
    let expected: Vec<_> = (0..QUERIES as Token)
        .map(|token| (token, Some(address), 0))
        .collect();
    assert_eq!(answers, expected);

    reactor.submit(&forwarder, &query("later.doh.test"), 99, Instant::now());
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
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
    let first = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    reactor.submit(&forwarder, &query("second.test"), 2, Instant::now());
    let second = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        first.iter().chain(&second).map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0), (2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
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
    let mut done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    reactor.submit(&forwarder, &query("slow.test"), 2, Instant::now());
    assert!(run(&poller, &mut reactor, 1, Duration::from_millis(100)).is_empty());
    reactor.submit(&forwarder, &query("behind.test"), 3, Instant::now());
    done.extend(run(&poller, &mut reactor, 2, Duration::from_secs(5)));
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
    let first = run(&poller, &mut reactor, 1, Duration::from_secs(1));
    reactor.submit(&forwarder, &query("stuck.test"), 2, Instant::now());
    assert!(run(&poller, &mut reactor, 1, Duration::from_millis(100)).is_empty());
    reactor.submit(&forwarder, &query("behind.test"), 3, Instant::now());
    assert!(run(&poller, &mut reactor, 1, Duration::from_millis(300)).is_empty());
    reactor.submit(&forwarder, &query("after.test"), 4, Instant::now());
    let rest = run(&poller, &mut reactor, 3, Duration::from_secs(2));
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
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
    let first = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    reactor.submit(&forwarder, &query("next.test"), 2, Instant::now());
    let second = run(&poller, &mut reactor, 1, Duration::from_secs(5));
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
    let done = run(&poller, &mut reactor, QUERIES, Duration::from_secs(5));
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
    let first = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    reactor.submit(&forwarder, &query("next.test"), 2, Instant::now());
    let second = run(&poller, &mut reactor, 1, Duration::from_secs(2));
    assert!(matches!(first.as_slice(), [Completion::Fail(1, _)]));
    assert_eq!(
        second.iter().map(answer).collect::<Vec<_>>(),
        [(2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 1);
}

fn queries_wait_for_the_check_off_the_reactor_thread(
    upstream: Upstream,
    trust: &Arc<TrustStore>,
    address: Ipv4Addr,
) {
    const LIMIT: Duration = Duration::from_secs(5);
    let (checking, started) = channel();
    let (pass, passes) = channel();
    let passes = Mutex::new(passes);
    crate::trust::set_revocation_hook(Box::new(move |_, host| {
        checking.send(host.to_string()).unwrap();
        passes.lock().unwrap().recv_timeout(LIMIT).unwrap();
        Ok(())
    }));
    let plain = Ipv4Addr::new(10, 0, 4, 1);
    let (tcp, _) = tcp_upstream(move |_, query| TcpReply::Answer(answer_for(query, plain)));
    let other = forwarder(vec![Upstream::tcp(tcp)], Strategy::Sequential);
    let forwarder = encrypted_forwarder(upstream, trust, LIMIT);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("first.test"), 1, Instant::now());
    let host = (0..100).find_map(|_| {
        assert!(run(&poller, &mut reactor, 1, Duration::from_millis(50)).is_empty());
        started.try_recv().ok()
    });
    let mut ready = Vec::new();
    let quiet = Duration::from_millis(100);
    poller.wait(&mut ready, Some(quiet)).unwrap();
    assert_eq!(
        ready,
        [],
        "확인하는 동안 읽지 않는 소켓이 poller를 깨웁니다"
    );
    reactor.submit(&forwarder, &query("second.test"), 2, Instant::now());
    reactor.submit(&other, &query("other.test"), 3, Instant::now());
    let meanwhile = run(&poller, &mut reactor, 1, LIMIT);
    pass.send(()).unwrap();
    let mut done = run(&poller, &mut reactor, 2, LIMIT);
    crate::trust::clear_revocation_hook();
    assert_eq!(host.as_deref(), Some("dns.test"));
    assert_eq!(
        meanwhile.iter().map(answer).collect::<Vec<_>>(),
        [(3, Some(plain), 0)]
    );
    done.sort_unstable_by_key(|completion| answer(completion).0);
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0), (2, Some(address), 0)]
    );
    assert!(started.try_recv().is_err(), "연결을 두 번 확인했습니다");
}

#[test]
fn queries_wait_for_the_check_of_a_dot_server() {
    let address = Ipv4Addr::new(10, 0, 2, 2);
    let upstream = dot_upstream(address, Script::Each);
    let server = Upstream::dot(upstream.addr, "dns.test");
    queries_wait_for_the_check_off_the_reactor_thread(server, &upstream.trust, address);
}

#[test]
fn queries_wait_for_the_check_of_a_doh_server() {
    let address = Ipv4Addr::new(10, 0, 3, 4);
    let upstream = answering_doh_upstream(address);
    let server = doh_at(upstream.addr);
    queries_wait_for_the_check_off_the_reactor_thread(server, &upstream.trust, address);
}

#[test]
fn queries_wait_for_the_check_of_a_quic_server() {
    let address = Ipv4Addr::new(10, 0, 1, 9);
    for alpn in [&b"doq"[..], b"h3"] {
        let upstream = quic_upstream(alpn, "dns.test", move |query, _| {
            Act::Answer(answer_for(query, address))
        });
        let server = match alpn {
            b"doq" => Upstream::doq(upstream.addr, "dns.test"),
            _ => Upstream::doh3(upstream.addr, "dns.test", "/dns-query"),
        };
        queries_wait_for_the_check_off_the_reactor_thread(server, &upstream.trust, address);
    }
}

fn behind_a_delay(to: SocketAddr, delay: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for client in listener.incoming().map_while(Result::ok) {
            std::thread::sleep(delay);
            let upstream = TcpStream::connect(to).unwrap();
            std::thread::spawn(move || relay(client, upstream));
        }
    });
    addr
}

#[test]
fn a_query_goes_out_on_the_connection_an_earlier_one_gave_up_on() {
    let address = Ipv4Addr::new(10, 0, 2, 9);
    let upstream = dot_upstream(address, Script::Each);
    let slow = behind_a_delay(upstream.addr, Duration::from_millis(1_300));
    let dot = || Upstream::dot(slow, "dns.test");
    let plain = Ipv4Addr::new(10, 0, 4, 2);
    let upstreams = vec![dot(), Upstream::udp(mock_udp(plain))];
    let timeout = Duration::from_secs(2);
    let first = Arc::new(
        Forwarder::with_upstreams(upstreams, timeout)
            .with_trust(upstream.trust.clone())
            .with_strategy(Strategy::Sequential),
    );
    let next = encrypted_forwarder(dot(), &upstream.trust, timeout);
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&first, &query("first.test"), 1, Instant::now());
    let mut done = run(&poller, &mut reactor, 1, timeout);
    reactor.submit(&next, &query("next.test"), 2, Instant::now());
    done.extend(run(&poller, &mut reactor, 1, timeout));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(plain), 1), (2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 1);
}

#[test]
fn a_server_that_never_shakes_hands_does_not_keep_its_connection() {
    let silent_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let servers = [
        Upstream::dot(silent_tcp.local_addr().unwrap(), "dns.test"),
        Upstream::doq(silent_udp.local_addr().unwrap(), "dns.test"),
    ];
    for server in servers {
        let plain = Upstream::udp(mock_udp(Ipv4Addr::new(10, 0, 4, 3)));
        let forwarder = Arc::new(
            Forwarder::with_upstreams(vec![server, plain], Duration::from_millis(400))
                .with_strategy(Strategy::Sequential),
        );
        let poller = Poller::new().unwrap();
        let mut reactor = ForwardReactor::new(&poller);
        reactor.submit(&forwarder, &query("silent.test"), 1, Instant::now());
        let done = run(&poller, &mut reactor, 1, Duration::from_secs(2));
        assert_eq!(answer(&done[0]).2, 1);
        let gone = (0..100).any(|_| {
            run(&poller, &mut reactor, 1, Duration::from_millis(20));
            reactor.sockets.links.links.iter().all(Option::is_none)
        });
        assert!(gone, "핸드셰이크에 답하지 않는 연결을 계속 쥐고 있습니다");
    }
}

#[test]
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    let told = upstream.over.recv_timeout(Duration::from_secs(10));
    told.expect("서버가 경고를 받지 못했습니다");
}

#[test]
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
    let first = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    reactor.submit(&forwarder, &query("second.test"), 2, Instant::now());
    let second = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        first.iter().chain(&second).map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0), (2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

fn ended_connection_is_replaced_by_a_resumed_one(
    upstream: TlsUpstream,
    at: fn(SocketAddr) -> Upstream,
    address: Ipv4Addr,
) {
    let forwarder = encrypted_forwarder(at(upstream.addr), &upstream.trust, Duration::from_secs(5));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    reactor.submit(&forwarder, &query("before.test"), 1, Instant::now());
    let first = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    let closed = (0..100).any(|_| {
        run(&poller, &mut reactor, 1, Duration::from_millis(50));
        upstream.over.try_recv().is_ok()
    });
    assert!(closed, "서버가 끝낸 연결의 소켓을 쥐고 있습니다");
    reactor.submit(&forwarder, &query("after.test"), 2, Instant::now());
    let second = run(&poller, &mut reactor, 1, Duration::from_secs(5));
    assert_eq!(
        first.iter().chain(&second).map(answer).collect::<Vec<_>>(),
        [(1, Some(address), 0), (2, Some(address), 0)]
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
    assert_eq!(
        upstream.resumed.load(Ordering::Relaxed),
        1,
        "새 연결이 세션을 재개하지 않고 핸드셰이크를 처음부터 했습니다"
    );
}

#[test]
fn a_dot_connection_the_server_ended_is_replaced_by_a_resumed_one() {
    let address = Ipv4Addr::new(10, 0, 2, 4);
    ended_connection_is_replaced_by_a_resumed_one(
        dot_upstream(address, Script::Ends),
        dot_at,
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
    let done = run(&poller, &mut reactor, 1, Duration::from_secs(4));
    assert_eq!(
        done.iter().map(answer).collect::<Vec<_>>(),
        [(1, Some(Ipv4Addr::new(10, 0, 2, 6)), 1)]
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "실패한 핸드셰이크를 시도 시간이 끝날 때까지 기다렸습니다"
    );
}

fn resumptions_by_each_forwarder(
    upstream: Upstream,
    trust: &Arc<TrustStore>,
    resumed: &AtomicUsize,
) -> [usize; 3] {
    let forwarder = || {
        Forwarder::with_upstreams(vec![upstream.clone()], Duration::from_secs(5))
            .with_trust(trust.clone())
    };
    let first = forwarder();
    let reloaded = forwarder().succeeding(&first);
    [first, reloaded, forwarder()].map(|forwarder| {
        forwarder.on_a_lane().resolve(&query("asked.test")).unwrap();
        resumed.load(Ordering::Relaxed)
    })
}

#[test]
fn a_reloaded_upstream_resumes_its_session_and_another_does_not() {
    let address = Ipv4Addr::new(10, 0, 4, 1);
    let over_tls = [
        (dot_upstream(address, Script::Each), dot_at as fn(_) -> _),
        (answering_doh_upstream(address), doh_at),
    ];
    for (upstream, at) in over_tls {
        let counts =
            resumptions_by_each_forwarder(at(upstream.addr), &upstream.trust, &upstream.resumed);
        assert_eq!(counts, [0, 1, 1]);
    }
    for (alpn, at) in [(&b"doq"[..], doq_at as fn(_) -> _), (b"h3", doh3_at)] {
        let resumed = Arc::new(AtomicUsize::new(0));
        let counted = resumed.clone();
        let upstream = quic_upstream(alpn, "dns.test", move |query, arrival| {
            counted.fetch_add(arrival.resumed.into(), Ordering::Relaxed);
            Act::Answer(answer_for(query, address))
        });
        let counts = resumptions_by_each_forwarder(at(upstream.addr), &upstream.trust, &resumed);
        assert_eq!(counts, [0, 1, 1]);
    }
}
