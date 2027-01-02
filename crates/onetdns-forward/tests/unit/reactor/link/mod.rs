mod doh;
mod dot;
mod resting;
mod sharing;

use super::*;

use std::net::{Ipv4Addr, TcpListener};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_core::test_sockets::udp_server;
use onetdns_core::test_time::WAIT;
use onetdns_proto::{Message, EDNS_CLIENT_SUBNET};
use onetdns_tls::TrustStore;

use crate::deadline::INITIAL_RTO;
use crate::forwarder::{Forwarder, Strategy};
use crate::reactor::{Completion, ForwardReactor, Submit, Token};
use crate::testing::proxy::behind_a_gate;
use crate::testing::quic::{quic_upstream, slow_upstream, Act};
use crate::testing::reactor::{answer, forwarder, gate, Answered, TestReactor};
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

impl Links<'_> {
    pub(crate) fn is_settled(&self) -> bool {
        self.links.iter().flatten().all(|link| match &link.conn {
            Ok(Conn::Quic(quic)) => link.is_up() && quic.is_acknowledged(),
            Ok(Conn::Stream(_)) => link.is_up() && link.check_by.is_none(),
            Err(_) => true,
        })
    }

    pub(crate) fn is_connecting(&self) -> bool {
        self.links.iter().flatten().any(|link| !link.is_up())
    }
}

fn each_answered(tokens: Range<Token>, address: Ipv4Addr) -> Vec<Answered> {
    tokens.map(|token| (token, Some(address), 0)).collect()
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
    let mut reactor = TestReactor::new();
    for token in 0..QUERIES as Token {
        let request = query(&format!("q{token}.quic.test"));
        assert!(matches!(
            reactor.submit(&forwarder, &request, token),
            Submit::Accepted
        ));
    }
    assert_eq!(
        reactor.answers(QUERIES),
        each_answered(0..QUERIES as Token, address)
    );

    reactor.submit(&forwarder, &query("later.quic.test"), 99);
    assert_eq!(reactor.answers(1), [(99, Some(address), 0)]);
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("untrusted.test"), 1);
    let done = reactor.finish(1);
    assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    assert_eq!(
        asked.load(Ordering::Relaxed),
        0,
        "인증서를 검증하지 못한 서버에 질의가 나갔습니다"
    );
    let close = upstream
        .closes
        .recv_timeout(WAIT)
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("first.test"), 1);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);

    reactor.submit(&forwarder, &query("second.test"), 2);
    reactor.pass_until(Duration::from_secs(2), ForwardReactor::is_connecting);
    assert_eq!(
        reactor.answers(1),
        [(2, Some(address), 0)],
        "죽은 연결에서 질의 시간을 다 썼습니다"
    );
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("idle.test"), 1);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    reactor.pass(Duration::from_secs(60 * 60));
    assert_eq!(
        reactor.next_wake(),
        None,
        "쉬는 시한이 지난 연결을 닫지 않았습니다"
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("kept.test"), 1);
    reactor.submit(&forwarder, &query("refused.test"), 2);
    assert_eq!(reactor.answers(2), each_answered(1..3, address));
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
    let close = upstream
        .closes
        .recv_timeout(WAIT)
        .expect("버린 연결이 서버에 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x100, None));
}

#[test]
fn a_query_that_times_out_is_called_back_and_leaves_the_link_up() {
    let address = Ipv4Addr::new(10, 0, 1, 5);
    let upstream = quic_upstream(b"doq", "dns.test", move |query, arrival| {
        if asks_for(query, "held") && arrival.queries < 5 {
            Act::Hold
        } else {
            Act::Answer(answer_for(query, address))
        }
    });
    let doq = || Upstream::doq(upstream.addr, "dns.test");
    let patient = encrypted_forwarder(doq(), &upstream.trust, Duration::from_secs(2));
    let mut reactor = TestReactor::new();
    for warm in ["warm.test", "measured.test"] {
        reactor.submit(&patient, &query(warm), 1);
        assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    }

    // QUIC sends again after 25 ms at the earliest, the longest an ACK may be held back.
    for timeout in [400, 10].map(Duration::from_millis) {
        let hasty = encrypted_forwarder(doq(), &upstream.trust, timeout);
        reactor.submit(&hasty, &query("held.test"), 2);
        reactor.pass_settled(timeout);
        let done = reactor.finish(1);
        assert!(
            matches!(done.as_slice(), [Completion::Fail(2, _)]),
            "답이 없는 질의는 시간이 다 되면 실패해야 합니다"
        );
    }

    reactor.submit(&patient, &query("after.test"), 3);
    assert_eq!(reactor.answers(1), [(3, Some(address), 0)]);
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "시간이 다 된 질의 하나 때문에 연결을 버렸습니다"
    );
    assert_eq!(
        upstream.unwanted.load(Ordering::Relaxed),
        2,
        "시간이 다 된 질의를 서버에 취소하지 않았습니다"
    );
}

#[test]
fn a_slow_answer_arrives_on_the_link_that_asked() {
    let address = Ipv4Addr::new(10, 0, 1, 10);
    let answers = Arc::new(AtomicBool::new(false));
    let upstream = slow_upstream(b"doq", address, answers.clone());
    let forwarder = encrypted_forwarder(
        Upstream::doq(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(4),
    );
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("slow.test"), 1);
    assert_eq!(reactor.pass_settled(Duration::from_secs(3)), 0);
    answers.store(true, Ordering::Relaxed);
    reactor.pass_settled(INITIAL_RTO);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "느리게 답하는 서버의 연결을 버렸습니다"
    );
}

#[test]
fn a_link_whose_server_acknowledges_outlives_its_first_query() {
    let address = Ipv4Addr::new(10, 0, 1, 11);
    let answers = Arc::new(AtomicBool::new(false));
    let upstream = slow_upstream(b"doq", address, answers.clone());
    let timeout = Duration::from_secs(4);
    let doq = Upstream::doq(upstream.addr, "dns.test");
    let forwarder = encrypted_forwarder(doq, &upstream.trust, timeout);
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("slow.test"), 1);
    reactor.pass_settled(timeout);
    let done = reactor.finish(1);
    assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    answers.store(true, Ordering::Relaxed);
    reactor.submit(&forwarder, &query("next.test"), 2);
    assert_eq!(reactor.answers(1), [(2, Some(address), 0)]);
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 1);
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
    let mut reactor = TestReactor::new();
    for name in ["busy.test", "reset.test"] {
        reactor.submit(&forwarder, &query(name), 1);
        let done = reactor.finish(1);
        assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    }

    reactor.submit(&forwarder, &query("after.test"), 2);
    assert_eq!(reactor.answers(1), [(2, Some(address), 0)]);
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
        let mut reactor = TestReactor::new();
        reactor.submit(&forwarder, &query("asked.test"), 1);
        let done = reactor.finish(1);
        assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
        let close = upstream
            .closes
            .recv_timeout(WAIT)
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("unreachable.test"), 1);
    reactor.pass(Duration::from_secs(1));
    assert_eq!(
        reactor.answers(1),
        [(1, Some(Ipv4Addr::new(10, 0, 1, 7)), 1)],
        "닿지 않는 업스트림이 전체 시간을 다 썼습니다"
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

fn queries_of_each_form() -> [Message; 3] {
    let mut optioned = query("optioned.test");
    let edns = optioned.edns.insert(Default::default());
    edns.dnssec_ok = true;
    edns.options
        .push(EDNS_CLIENT_SUBNET, &[0, 1, 24, 0, 192, 0, 2]);
    let long = format!("{}.{}.test", "a".repeat(63), "b".repeat(63));
    [query("plain.test"), optioned, query(&long)]
}

#[test]
fn encrypted_upstreams_get_every_query_padded() {
    let address = Ipv4Addr::new(10, 0, 3, 2);
    let quic = |alpn| {
        quic_upstream(alpn, "dns.test", move |query, _| {
            Act::Answer(answer_for(query, address))
        })
    };
    let dot = dot_upstream(address, Script::Each);
    let doh = answering_doh_upstream(address);
    let (doq, doh3) = (quic(b"doq"), quic(b"h3"));
    for (upstream, trust) in [
        (dot_at(dot.addr), &dot.trust),
        (doh_at(doh.addr), &doh.trust),
        (doq_at(doq.addr), &doq.trust),
        (doh3_at(doh3.addr), &doh3.trust),
    ] {
        let forwarder = encrypted_forwarder(upstream, trust, WAIT);
        let mut reactor = TestReactor::new();
        for (token, request) in (0..).zip(queries_of_each_form()) {
            reactor.submit(&forwarder, &request, token);
            assert_eq!(reactor.answers(1), [(token, Some(address), 0)]);
        }
    }
}

#[test]
fn plain_upstreams_get_queries_as_they_are() {
    let address = Ipv4Addr::new(10, 0, 3, 3);
    let asked = move |query: &Message| {
        let mut forms = queries_of_each_form().into_iter();
        let same = forms.any(|form| (&form.question, &form.edns) == (&query.question, &query.edns));
        same.then(|| answer_for(query, address))
    };
    let (tcp, _) =
        tcp_upstream(move |_, query| asked(query).map_or(TcpReply::Silence, TcpReply::Answer));
    let udp = udp_server(([127, 0, 0, 1], 0), asked);
    for upstream in [Upstream::udp(udp), Upstream::tcp(tcp)] {
        let forwarder = forwarder(vec![upstream], Strategy::Sequential);
        let mut reactor = TestReactor::new();
        for (token, request) in (0..).zip(queries_of_each_form()) {
            reactor.submit(&forwarder, &request, token);
            assert_eq!(reactor.answers(1), [(token, Some(address), 0)]);
        }
    }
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
    let mut reactor = TestReactor::new();
    for token in 0..QUERIES as Token {
        let name = format!("q{token}.doh.test");
        let submitted = reactor.submit(&forwarder, &query(&name), token);
        assert!(matches!(submitted, Submit::Accepted));
    }
    assert_eq!(
        reactor.answers(QUERIES),
        each_answered(0..QUERIES as Token, address)
    );

    reactor.submit(&forwarder, &query("later.doh.test"), 99);
    assert_eq!(reactor.answers(1), [(99, Some(address), 0)]);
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("first.test"), 1);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    reactor.submit(&forwarder, &query("second.test"), 2);
    reactor.pass(INITIAL_RTO);
    assert_eq!(reactor.answers(1), [(2, Some(address), 0)]);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
fn the_query_behind_a_slow_doh_answer_waits_its_turn() {
    let address = Ipv4Addr::new(10, 0, 3, 6);
    let (gate, gated) = gate();
    let upstream = doh_upstream(move |query| {
        if asks_for(query, "slow") {
            gated.wait();
        }
        DohReply::Answer(answer_for(query, address))
    });
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("first.test"), 1);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    reactor.submit(&forwarder, &query("slow.test"), 2);
    assert_eq!(reactor.pass(Duration::from_millis(100)), 0);
    reactor.submit(&forwarder, &query("behind.test"), 3);
    assert_eq!(reactor.pass(Duration::from_millis(700)), 0);
    gate.open();
    assert_eq!(reactor.answers(2), each_answered(2..4, address));
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "서버가 답하는 중인 링크를 버리고 새 연결로 다시 물었습니다"
    );
}

#[test]
fn a_doh_link_silent_for_a_whole_try_gives_way_to_a_new_one() {
    let address = Ipv4Addr::new(10, 0, 3, 7);
    let (_gate, gated) = gate();
    let upstream = doh_upstream(move |query| {
        if asks_for(query, "stuck") {
            gated.wait();
        }
        DohReply::Answer(answer_for(query, address))
    });
    let forwarder = encrypted_forwarder(
        doh_at(upstream.addr),
        &upstream.trust,
        Duration::from_secs(1),
    );
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("first.test"), 1);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    reactor.submit(&forwarder, &query("stuck.test"), 2);
    reactor.now += Duration::from_millis(1);
    reactor.wait_for(ForwardReactor::is_settled);
    assert_eq!(reactor.pass(Duration::from_millis(99)), 0);
    reactor.submit(&forwarder, &query("behind.test"), 3);
    assert_eq!(reactor.pass(Duration::from_millis(300)), 0);
    reactor.submit(&forwarder, &query("after.test"), 4);
    reactor.pass(Duration::from_millis(700));
    let rest = reactor.finish(3);
    let answered = rest
        .iter()
        .filter(|completion| matches!(completion, Completion::Answer(..)))
        .map(answer);
    assert_eq!(answered.collect::<Vec<_>>(), [(4, Some(address), 0)]);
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("refused.test"), 1);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("busy.test"), 1);
    let first = reactor.finish(1);
    reactor.submit(&forwarder, &query("next.test"), 2);
    let second = reactor.finish(1);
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
    let mut reactor = TestReactor::new();
    for token in 0..QUERIES as Token {
        let name = format!("q{token}.order.test");
        let submitted = reactor.submit(&forwarder, &query(&name), token);
        assert!(matches!(submitted, Submit::Accepted));
    }
    assert_eq!(
        reactor.answers(QUERIES),
        each_answered(0..QUERIES as Token, address)
    );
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("left.test"), 1);
    reactor.pass(Duration::from_millis(1));
    reactor.wait_for(ForwardReactor::is_settled);
    reactor.pass(Duration::from_millis(499));
    let first = reactor.finish(1);
    assert!(matches!(first.as_slice(), [Completion::Fail(1, _)]));
    reactor.submit(&forwarder, &query("next.test"), 2);
    assert_eq!(reactor.answers(1), [(2, Some(address), 0)]);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 1);
}

fn queries_wait_for_the_check_off_the_reactor_thread(
    upstream: Upstream,
    trust: &Arc<TrustStore>,
    address: Ipv4Addr,
) {
    let (checking, started) = channel();
    let (pass, passes) = channel();
    let passes = Mutex::new(passes);
    crate::trust::set_revocation_hook(Box::new(move |_, host| {
        checking.send(host.to_string()).unwrap();
        passes.lock().unwrap().recv_timeout(WAIT).unwrap();
        Ok(())
    }));
    let plain = Ipv4Addr::new(10, 0, 4, 1);
    let (tcp, _) = tcp_upstream(move |_, query| TcpReply::Answer(answer_for(query, plain)));
    let other = forwarder(vec![Upstream::tcp(tcp)], Strategy::Sequential);
    let forwarder = encrypted_forwarder(upstream, trust, Duration::from_secs(5));
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("first.test"), 1);
    let mut host = None;
    reactor.wait_for(|_| {
        host = started.try_recv().ok();
        host.is_some()
    });
    assert_eq!(
        reactor.turn(Duration::from_millis(100)),
        0,
        "확인하는 동안 읽지 않는 소켓이 poller를 깨웁니다"
    );
    reactor.submit(&forwarder, &query("second.test"), 2);
    reactor.submit(&other, &query("other.test"), 3);
    let meanwhile = reactor.answers(1);
    pass.send(()).unwrap();
    let checked = reactor.answers(2);
    crate::trust::clear_revocation_hook();
    assert_eq!(host.as_deref(), Some("dns.test"));
    assert_eq!(meanwhile, [(3, Some(plain), 0)]);
    assert_eq!(checked, each_answered(1..3, address));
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

#[test]
fn a_query_goes_out_on_the_connection_an_earlier_one_gave_up_on() {
    let address = Ipv4Addr::new(10, 0, 2, 9);
    let upstream = dot_upstream(address, Script::Each);
    let (gate, gated) = gate();
    let slow = behind_a_gate(upstream.addr, gated);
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
    let mut reactor = TestReactor::new();
    reactor.submit(&first, &query("first.test"), 1);
    reactor.pass(timeout / 2);
    assert_eq!(reactor.answers(1), [(1, Some(plain), 1)]);
    reactor.submit(&next, &query("next.test"), 2);
    assert_eq!(reactor.pass(timeout / 4), 0);
    gate.open();
    assert_eq!(reactor.answers(1), [(2, Some(address), 0)]);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 1);
}

#[test]
fn a_query_that_joined_late_outlives_a_connection_that_never_opens() {
    let address = Ipv4Addr::new(10, 0, 2, 13);
    let upstream = dot_upstream(address, Script::Each);
    let (gate, gated) = gate();
    let dot = Upstream::dot(behind_a_gate(upstream.addr, gated), "dns.test");
    let timeout = Duration::from_secs(2);
    let forwarder = encrypted_forwarder(dot, &upstream.trust, timeout);
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("first.test"), 1);
    reactor.pass(timeout / 2);
    reactor.submit(&forwarder, &query("late.test"), 2);
    reactor.pass(timeout / 2);
    let failed = reactor.finish(1);
    assert!(matches!(
        failed[..],
        [Completion::Fail(1, ForwardError::Timeout)]
    ));
    drop(gate);
    assert_eq!(reactor.answers(1), [(2, Some(address), 0)]);
}

#[test]
fn only_a_query_on_a_connection_that_never_opened_counts_as_unsent() {
    let refused = || ForwardError::Io("Connection refused".into());
    for (error, reached, unsent) in [
        (ForwardError::Timeout, Reached::Nothing, true),
        (ForwardError::Timeout, Reached::Host, true),
        (ForwardError::Timeout, Reached::Service, false),
        (refused(), Reached::Nothing, false),
    ] {
        let case = format!("{error:?}, {reached:?}");
        let answered = false;
        let lost = Lost::from(LinkLost {
            error,
            reached,
            answered,
        });
        assert_eq!(lost.asks_again(false), unsent, "{case}");
    }
}

#[test]
fn a_server_that_never_shakes_hands_does_not_keep_its_connection() {
    let silent_tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let servers = [
        Upstream::dot(silent_tcp.local_addr().unwrap(), "dns.test"),
        Upstream::doq(silent_udp.local_addr().unwrap(), "dns.test"),
    ];
    let timeout = Duration::from_millis(400);
    for server in servers {
        let plain = Upstream::udp(mock_udp(Ipv4Addr::new(10, 0, 4, 3)));
        let forwarder = Arc::new(
            Forwarder::with_upstreams(vec![server, plain], timeout)
                .with_strategy(Strategy::Sequential),
        );
        let mut reactor = TestReactor::new();
        reactor.submit(&forwarder, &query("silent.test"), 1);
        reactor.pass(timeout / 2);
        assert_eq!(reactor.answers(1)[0].2, 1);
        reactor.pass(timeout / 2);
        assert!(
            reactor.sockets.links.links.iter().all(Option::is_none),
            "핸드셰이크에 답하지 않는 연결을 계속 쥐고 있습니다"
        );
    }
}

#[test]
fn a_dot_certificate_the_revocation_check_rejects_fails_the_query_and_tells_the_server() {
    type Check = fn(&[onetdns_tls::X509], &str) -> Result<(), String>;
    let checks: [Check; 2] = [
        |_, _| Err("폐기됨".to_string()),
        |_, _| panic!("끝나지 못한 폐기 확인"),
    ];
    for check in checks {
        let (addr, trust, reads) = crate::testing::tls_first_read_recorder(b"dot");
        let forwarder = encrypted_forwarder(
            Upstream::dot(addr, "dns.test"),
            &trust,
            Duration::from_secs(5),
        );
        crate::trust::set_revocation_hook(Box::new(check));
        let mut reactor = TestReactor::new();
        reactor.submit(&forwarder, &query("revoked.test"), 1);
        let done = reactor.finish(1);
        crate::trust::clear_revocation_hook();
        assert!(
            matches!(
                done.as_slice(),
                [Completion::Fail(1, ForwardError::Certificate(_))]
            ),
            "폐기 확인이 통과시키지 않은 서버를 거부하지 않았습니다"
        );
        let read = reads
            .recv_timeout(WAIT)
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
}

#[test]
fn a_dot_record_that_does_not_open_is_answered_with_an_alert() {
    let upstream = dot_upstream(Ipv4Addr::new(10, 0, 2, 8), Script::Forges);
    let forwarder = encrypted_forwarder(
        Upstream::dot(upstream.addr, "dns.test"),
        &upstream.trust,
        Duration::from_secs(5),
    );
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("forged.test"), 1);
    let done = reactor.finish(1);
    assert!(matches!(done.as_slice(), [Completion::Fail(1, _)]));
    let told = upstream.over.recv_timeout(WAIT);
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("first.test"), 1);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    reactor.submit(&forwarder, &query("second.test"), 2);
    reactor.pass(INITIAL_RTO);
    assert_eq!(reactor.answers(1), [(2, Some(address), 0)]);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

fn ended_connection_is_replaced_by_a_resumed_one(
    upstream: TlsUpstream,
    at: fn(SocketAddr) -> Upstream,
    address: Ipv4Addr,
) {
    let forwarder = encrypted_forwarder(at(upstream.addr), &upstream.trust, Duration::from_secs(5));
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("before.test"), 1);
    assert_eq!(reactor.answers(1), [(1, Some(address), 0)]);
    reactor.wait_for(|_| upstream.over.try_recv().is_ok());
    reactor.submit(&forwarder, &query("after.test"), 2);
    assert_eq!(reactor.answers(1), [(2, Some(address), 0)]);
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
    let mut reactor = TestReactor::new();
    reactor.submit(&forwarder, &query("untrusted.test"), 1);
    assert_eq!(
        reactor.answers(1),
        [(1, Some(Ipv4Addr::new(10, 0, 2, 6)), 1)]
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
