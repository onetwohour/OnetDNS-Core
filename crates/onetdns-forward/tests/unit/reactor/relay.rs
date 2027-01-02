use super::*;
use std::net::{Shutdown, TcpListener};
use std::sync::atomic::Ordering;
use std::sync::mpsc::channel;
use std::sync::Mutex;
use std::thread;

use onetdns_core::test_sockets::free_addr;
use onetdns_core::test_time::WAIT;
use onetdns_core::MutexExt;
use onetdns_http2::AppResponse;

use crate::reactor::{Completion, Submit};
use crate::testing::proxy::behind_a_gate;
use crate::testing::reactor::{gate, TestReactor};
use crate::testing::relay::{relays, reversed, target, Target, LIMIT};

fn answering_once(media: ObliviousMedia) -> Target {
    target(move |before, message, socket| {
        if before == 0 {
            return reversed(media, message);
        }
        socket.shutdown(Shutdown::Both).unwrap();
        AppResponse::Reset
    })
}

fn request(
    to: &Arc<RelayServer>,
    addr: SocketAddr,
    message: &[u8],
    timeout: Duration,
) -> Arc<RelayRequest> {
    Arc::new(RelayRequest {
        to: to.clone(),
        addr,
        message: message.to_vec(),
        timeout,
    })
}

fn relayed(done: Vec<Completion>) -> Vec<(Token, Result<Relayed, RelayError>)> {
    done.into_iter()
        .map(|completion| match completion {
            Completion::Relayed(token, result) => (token, result),
            _ => panic!("릴레이가 아닌 것이 끝났습니다"),
        })
        .collect()
}

fn message(bytes: &[u8]) -> Result<Relayed, RelayError> {
    Ok(Relayed::Message(bytes.to_vec()))
}

#[test]
fn a_connection_at_rest_goes_to_whichever_thread_asks_next() {
    let media = ObliviousMedia::Odoh;
    let target = target(move |_, message, _| reversed(media, message));
    let (to, addr) = (target.relays(media), target.addr);
    for _ in 0..4 {
        let to = to.clone();
        let asked = thread::spawn(move || to.ask(addr, b"abc", LIMIT));
        assert_eq!(asked.join().unwrap(), message(b"cba"));
    }
    assert_eq!(target.counts(), (1, 4));
}

#[test]
fn relays_under_way_at_once_share_a_connection() {
    let media = ObliviousMedia::Ohttp;
    let target = target(move |_, message, _| reversed(media, message));
    let to = target.relays(media);
    let mut reactor = TestReactor::new();
    for token in 0..8 {
        let request = request(&to, target.addr, &[b'a', token as u8], LIMIT);
        let submitted = reactor.relay(&request, token);
        assert!(matches!(submitted, Submit::Accepted));
    }
    let mut done = relayed(reactor.finish(8));
    done.sort_unstable_by_key(|(token, _)| *token);
    let expected = (0..8).map(|token| (token, message(&[token as u8, b'a'])));
    assert_eq!(done, Vec::from_iter(expected));
    assert_eq!(target.counts(), (1, 8));
}

/// RFC 9458 forbids sending an Encapsulated Request again; an ODoH message may go again.
#[test]
fn only_odoh_messages_are_sent_again_after_a_kept_connection_ends() {
    let target_of = |media| {
        let target = answering_once(media);
        let to = target.relays(media);
        (target, to)
    };
    let (target, to) = target_of(ObliviousMedia::Ohttp);
    assert_eq!(to.ask(target.addr, b"abc", LIMIT), message(b"cba"));
    assert_eq!(
        to.ask(target.addr, b"abc", LIMIT),
        Err(RelayError::ConnectionTerminated)
    );
    assert_eq!(target.counts(), (1, 2));

    let (target, to) = target_of(ObliviousMedia::Odoh);
    assert_eq!(to.ask(target.addr, b"abc", LIMIT), message(b"cba"));
    assert_eq!(to.ask(target.addr, b"abc", LIMIT), message(b"cba"));
    assert_eq!(target.counts(), (2, 3));
}

#[test]
fn the_retry_after_a_dead_kept_connection_connects_anew() {
    let media = ObliviousMedia::Odoh;
    let target = answering_once(media);
    let to = target.relays(media);
    let mut reactors = [(); 2].map(|()| TestReactor::new());
    for reactor in &mut reactors {
        let request = request(&to, target.addr, b"abc", LIMIT);
        let submitted = reactor.relay(&request, 1);
        assert!(matches!(submitted, Submit::Accepted));
    }
    for reactor in &mut reactors {
        let done = relayed(reactor.finish(1));
        assert_eq!(done, [(1, message(b"cba"))]);
    }
    assert_eq!(target.counts(), (2, 2));
    assert_eq!(
        to.ask(target.addr, b"abc", LIMIT),
        message(b"cba"),
        "두 번째 죽은 연결이 아니라 새 연결로 보내야 합니다"
    );
    assert_eq!(target.counts(), (3, 4));
    assert_eq!(target.resumed.load(Ordering::Relaxed), 0);
}

#[test]
fn a_relay_that_ends_past_its_time_is_not_sent_again() {
    let media = ObliviousMedia::Odoh;
    let (closed, closing) = channel();
    let closed = Mutex::new(closed);
    let target = target(move |before, message, socket| {
        if before == 0 {
            return reversed(media, message);
        }
        socket.shutdown(Shutdown::Both).unwrap();
        closed.lock_recover().send(()).unwrap();
        AppResponse::Reset
    });
    let to = target.relays(media);
    assert_eq!(to.ask(target.addr, b"abc", LIMIT), message(b"cba"));

    let mut reactor = TestReactor::new();
    let submitted = reactor.relay(&request(&to, target.addr, b"abc", LIMIT), 1);
    assert!(matches!(submitted, Submit::Accepted));
    reactor.advance(&[]);
    closing.recv_timeout(WAIT).unwrap();
    let (since, now) = (Instant::now(), reactor.now);
    while !reactor.sockets.links.has_woken() {
        assert!(since.elapsed() < WAIT);
        reactor.sockets.links.drive(0, now);
    }
    reactor.now += LIMIT;
    reactor.advance(&[]);
    let done = relayed(std::mem::take(&mut reactor.done));
    assert_eq!(done, [(1, Err(RelayError::ConnectionTerminated))]);
}

#[test]
fn a_relay_waits_for_a_socket_until_its_target_shares_connections() {
    let media = ObliviousMedia::Odoh;
    let target = target(move |_, message, _| reversed(media, message));
    let to = target.relays(media);
    let request = request(&to, target.addr, b"abc", LIMIT);
    let mut reactor = TestReactor::new();
    reactor.set_sockets(1);
    let accepts =
        |reactor: &mut TestReactor| matches!(reactor.relay(&request, 1), Submit::Accepted);
    for _ in 0..2 {
        assert!(accepts(&mut reactor) && !accepts(&mut reactor));
        assert_eq!(reactor.finish(1).len(), 1);
        assert_eq!(reactor.live(), 0);
    }
    assert!((0..4).all(|_| accepts(&mut reactor)));
    assert_eq!(reactor.finish(4).len(), 4);
    assert_eq!(reactor.live(), 0);
}

#[test]
fn a_reply_that_is_no_message_keeps_the_connection() {
    let media = ObliviousMedia::Odoh;
    let target = target(move |_, message, _| match message {
        b"status" => AppResponse::Status("401"),
        b"reset" => AppResponse::Reset,
        b"other" => reversed(ObliviousMedia::Ohttp, message),
        b"large" => reversed(media, &[0; 1 << 18]),
        _ => reversed(media, message),
    });
    let to = target.relays(media);
    let ask = |message: &[u8]| to.ask(target.addr, message, LIMIT);
    assert_eq!(ask(b"status"), Ok(Relayed::Status(401)));
    assert_eq!(ask(b"other"), Err(RelayError::HttpProtocol));
    assert_eq!(ask(b"reset"), Err(RelayError::HttpProtocol));
    assert_eq!(ask(b"abc"), message(b"cba"));
    assert_eq!(target.counts(), (1, 4));
    assert_eq!(ask(b"large"), Err(RelayError::HttpProtocol));
}

#[test]
fn a_target_that_answers_too_late_costs_only_its_request() {
    let media = ObliviousMedia::Ohttp;
    let (gate, gated) = gate();
    let target = target(move |_, message, _| {
        if message == b"held" {
            gated.wait();
        }
        reversed(media, message)
    });
    let to = target.relays(media);
    let mut reactor = TestReactor::new();
    reactor.relay(&request(&to, target.addr, b"held", LIMIT), 1);
    reactor.wait_for(|_| gate.reached() == 1);
    reactor.pass(LIMIT);
    let held = relayed(reactor.finish(1));
    assert_eq!(held, [(1, Err(RelayError::HttpResponseTimeout))]);
    gate.open();
    assert_eq!(to.ask(target.addr, b"abc", LIMIT), message(b"cba"));
}

#[test]
fn a_target_is_timed_from_the_start_of_its_relay() {
    let media = ObliviousMedia::Ohttp;
    let (gate, gated) = gate();
    let target = target(move |_, message, _| {
        gated.wait();
        reversed(media, message)
    });
    let to = target.relays(media);
    let mut reactor = TestReactor::new();
    reactor.relay(&request(&to, target.addr, b"abc", LIMIT), 1);
    reactor.wait_for(|_| gate.reached() == 1);
    assert_eq!(reactor.pass(LIMIT / 2), 0);
    gate.open();
    assert_eq!(relayed(reactor.finish(1)), [(1, message(b"cba"))]);
    let stat = to.stat.report(String::new(), String::new());
    assert_eq!(stat.ewma_ms, (LIMIT / 2).as_secs_f64() * 1e3);
}

#[test]
fn a_request_that_joined_late_outlives_a_connection_that_never_opens() {
    for media in [ObliviousMedia::Odoh, ObliviousMedia::Ohttp] {
        let target = target(move |_, message, _| reversed(media, message));
        let (gate, gated) = gate();
        let (to, addr) = (target.relays(media), behind_a_gate(target.addr, gated));
        let mut reactor = TestReactor::new();
        reactor.relay(&request(&to, addr, b"abc", LIMIT), 1);
        reactor.pass(LIMIT / 2);
        reactor.relay(&request(&to, addr, b"def", LIMIT), 2);
        reactor.pass(LIMIT / 2);
        let timed_out = Err(RelayError::ConnectionTimeout);
        assert_eq!(relayed(reactor.finish(1)), [(1, timed_out)]);
        drop(gate);
        assert_eq!(relayed(reactor.finish(1)), [(2, message(b"fed"))]);
    }
}

#[test]
fn a_target_out_of_reach_is_named_by_how_far_it_got() {
    let media = ObliviousMedia::Ohttp;
    let to = relays(media, "/q", TrustStore::system());
    assert_eq!(
        to.ask(free_addr(), b"sealed", LIMIT),
        Err(RelayError::ConnectionRefused)
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let late = LIMIT / 2;
    for asked in [&[(1, late)][..], &[(2, LIMIT), (1, late)]] {
        let mut reactor = TestReactor::new();
        for &(token, timeout) in asked {
            let submitted = reactor.relay(&request(&to, addr, b"a", timeout), token);
            assert!(matches!(submitted, Submit::Accepted));
        }
        reactor.pass(late);
        let done = relayed(reactor.finish(1));
        assert_eq!(done, [(1, Err(RelayError::ConnectionTimeout))]);
    }
    let hang_up = thread::spawn(move || [(); 3].map(|()| drop(listener.accept())));
    let gone = to.ask(addr, b"sealed", LIMIT);
    assert_eq!(gone, Err(RelayError::ConnectionTerminated));
    hang_up.join().unwrap();

    let target = target(move |_, message, _| reversed(media, message));
    assert_eq!(
        to.ask(target.addr, b"sealed", LIMIT),
        Err(RelayError::TlsCertificate)
    );
    assert_eq!(target.requests.load(Ordering::Relaxed), 0);
}

#[test]
fn each_failure_has_its_proxy_status() {
    let io = || ForwardError::Io(String::new());
    let cases = [
        (io(), Reached::Nothing, "connection_refused"),
        (io(), Reached::Host, "connection_terminated"),
        (io(), Reached::Service, "connection_terminated"),
        (
            ForwardError::Timeout,
            Reached::Nothing,
            "connection_timeout",
        ),
        (ForwardError::Timeout, Reached::Host, "connection_timeout"),
        (
            ForwardError::Timeout,
            Reached::Service,
            "http_response_timeout",
        ),
        (
            ForwardError::Certificate(String::new()),
            Reached::Host,
            "tls_certificate_error",
        ),
        (
            ForwardError::Tls(TlsError::UnknownCa),
            Reached::Host,
            "tls_certificate_error",
        ),
        (
            ForwardError::Tls(TlsError::Decrypt),
            Reached::Host,
            "tls_protocol_error",
        ),
        (
            ForwardError::BadResponse,
            Reached::Service,
            "http_protocol_error",
        ),
        (ForwardError::Busy, Reached::Nothing, "proxy_internal_error"),
    ];
    for (error, reached, status) in cases {
        let named = RelayError::of(&error, reached);
        assert_eq!(named.proxy_status(), status, "{error:?} {reached:?}");
    }
}
