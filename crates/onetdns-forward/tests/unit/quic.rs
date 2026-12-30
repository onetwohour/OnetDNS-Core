use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::thread;

use onetdns_proto::RData;

use crate::forwarder::Forwarder;
use crate::opportunistic::{tickets, Encryption};
use crate::testing::quic::{quic_upstream, slow_upstream, Act, Arrival, QuicUpstream};
use crate::testing::{answer_for, query};
use crate::upstream::Upstream;

const PROTOCOLS: [Protocol; 2] = [Protocol::Doq, Protocol::Doh3];
const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 44);
const TIMEOUT: Duration = Duration::from_secs(30);
/// Well before `TIMEOUT`.
const EARLY: Duration = Duration::from_secs(10);

fn serve(
    protocol: Protocol,
    act: impl FnMut(&Message, &Arrival) -> Act + Send + 'static,
) -> QuicUpstream {
    quic_upstream(protocol.alpn(), "dns.test", act)
}

fn answer_all(query: &Message, _: &Arrival) -> Act {
    Act::Answer(answer_for(query, ADDRESS))
}

fn forwarder_to(protocol: Protocol, upstream: &QuicUpstream) -> Forwarder {
    let server = match protocol {
        Protocol::Doq => Upstream::doq(upstream.addr, "dns.test"),
        Protocol::Doh3 => Upstream::doh3(upstream.addr, "dns.test", "/dns-query"),
    };
    Forwarder::with_upstreams(vec![server], TIMEOUT).with_trust(upstream.trust.clone())
}

fn server(protocol: Protocol, upstream: &QuicUpstream) -> Server<'static> {
    match protocol {
        Protocol::Doq => Server::doq(upstream.addr, "dns.test"),
        Protocol::Doh3 => Server::doh3(upstream.addr, "dns.test", "/dns-query"),
    }
}

/// Over the connection this thread keeps to `upstream`.
fn exchange_with(
    protocol: Protocol,
    upstream: &QuicUpstream,
    timeout: Duration,
) -> Result<Message, ForwardError> {
    let request = query("asked.test");
    let wire = request.try_encode().unwrap();
    let server = server(protocol, upstream);
    exchange(server, &wire, &request, timeout, &upstream.trust)
}

fn key(protocol: Protocol, upstream: &QuicUpstream) -> Key {
    Key {
        addr: upstream.addr,
        name: "dns.test".to_string(),
        protocol,
        scope: tls_cache_scope(&upstream.trust),
    }
}

fn connect(protocol: Protocol, upstream: &QuicUpstream) -> QuicConn {
    QuicConn::open(key(protocol, upstream), &upstream.trust, Instant::now()).unwrap()
}

fn ask(conn: &mut QuicConn, upstream: &QuicUpstream) -> Result<Message, ForwardError> {
    let request = query("asked.test");
    let wire = request.try_encode().unwrap();
    let server = server(conn.client.protocol(), upstream);
    conn.ask(server, &wire, &request, Instant::now() + TIMEOUT)
        .map_err(|lost| lost.error)?
}

/// Sends a query at `now`. `answer_on` takes what this returns.
fn send(conn: &mut QuicConn, now: Instant) -> (u64, Message) {
    let request = query("asked.test");
    let wire = request.try_encode().unwrap();
    let stream = conn.send(&wire, "dns.test", "/dns-query").unwrap();
    conn.flush(now).unwrap();
    (stream, request)
}

/// Waits for the answer to a query, driving the connection by `clock`.
fn answer_on(
    conn: &mut QuicConn,
    (stream, request): (u64, Message),
    clock: impl Fn() -> Instant,
) -> Message {
    let limit = Instant::now() + TIMEOUT;
    loop {
        if let Some(answer) = conn.poll_answer(stream, &request, clock()) {
            return answer.map_err(|lost| lost.error).unwrap().unwrap();
        }
        let name = conn.client.protocol().name();
        assert!(Instant::now() < limit, "{name}: 답이 오지 않았습니다");
        conn.wait(limit).unwrap();
    }
}

/// Sends whatever the connection sends from now on to a socket that never answers.
fn lose(conn: &QuicConn) -> UdpSocket {
    let elsewhere = udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = elsewhere.local_addr().unwrap();
    conn.socket().connect(addr).unwrap();
    elsewhere
}

fn connections(upstream: &QuicUpstream) -> usize {
    upstream.connections.load(Ordering::Relaxed)
}

/// The error code and frame type the upstream was told as the client closed a connection.
fn told(upstream: &QuicUpstream) -> (u64, Option<u64>) {
    let close = upstream
        .closes
        .recv_timeout(Duration::from_secs(10))
        .expect("클라이언트가 종료를 알리지 않았습니다");
    (close.error_code, close.frame_type)
}

#[test]
fn queries_to_a_server_go_over_one_connection() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let forwarder = forwarder_to(protocol, &upstream);
        for id in 1..=3 {
            let mut request = query("asked.test");
            request.header.id = id;
            let answer = forwarder.resolve(&request).unwrap();
            assert_eq!(answer.header.id, id);
            assert_eq!(answer.answers[0].rdata, RData::A(ADDRESS));
            // Longer than a server that owes an answer may stay silent.
            thread::sleep(Duration::from_millis(120));
        }
        assert_eq!(connections(&upstream), 1, "{}", protocol.name());
    }
}

#[test]
fn a_query_lost_twice_on_the_way_is_answered_on_its_connection() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn, &upstream).unwrap();
        let elsewhere = lose(&conn);
        let asked = send(&mut conn, Instant::now());
        let probe = conn.wake_by().unwrap();
        conn.drive(probe, |_, _| {}).unwrap();
        drop(elsewhere);
        conn.socket().connect(upstream.addr).unwrap();
        let second_probe = conn.wake_by().unwrap();
        answer_on(&mut conn, asked, || second_probe);
    }
}

#[test]
fn a_handshake_is_tried_until_it_gets_through() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        let elsewhere = lose(&conn);
        let started = Instant::now();
        let asked = send(&mut conn, started);
        let mut now = started;
        while now < started + Duration::from_secs(5) {
            now = conn.wake_by().unwrap();
            conn.drive(now, |_, _| {}).unwrap();
        }
        drop(elsewhere);
        conn.socket().connect(upstream.addr).unwrap();
        now = conn.wake_by().unwrap();
        answer_on(&mut conn, asked, || now);
    }
}

#[test]
fn a_kept_connection_whose_server_went_away_gives_way_to_a_new_one() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, |query, _| {
            Act::AnswerAndVanish(answer_for(query, ADDRESS))
        });
        let forwarder = forwarder_to(protocol, &upstream);
        forwarder.resolve(&query("first.test")).unwrap();
        let asked = Instant::now();
        forwarder.resolve(&query("second.test")).unwrap();
        let waited = asked.elapsed();
        assert!(waited < EARLY, "{}: {waited:?}", protocol.name());
        assert_eq!(connections(&upstream), 2, "{}", protocol.name());
    }
}

/// The server has acknowledged the query, so only a PING it leaves unanswered shows it gone.
#[test]
fn a_query_a_new_connection_loses_fails_early_and_is_not_asked_again() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, |_, _| Act::Vanish);
        let asked = Instant::now();
        let result = forwarder_to(protocol, &upstream).resolve(&query("gone.test"));
        let waited = asked.elapsed();
        assert!(result.is_err(), "{result:?}");
        assert!(waited < EARLY, "{}: {waited:?}", protocol.name());
        assert_eq!(connections(&upstream), 1, "{}", protocol.name());
    }
}

#[test]
fn a_slow_answer_arrives_on_the_connection_that_asked() {
    for protocol in PROTOCOLS {
        let upstream = slow_upstream(protocol.alpn(), ADDRESS);
        let answer = forwarder_to(protocol, &upstream)
            .resolve(&query("slow.test"))
            .unwrap();
        assert_eq!(answer.answers[0].rdata, RData::A(ADDRESS));
        assert_eq!(
            connections(&upstream),
            1,
            "{}: 느리게 답하는 서버의 연결을 버렸습니다",
            protocol.name()
        );
    }
}

#[test]
fn a_client_that_slept_asks_the_server_before_giving_it_up() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, |_, _| Act::Vanish);
        let mut conn = connect(protocol, &upstream);
        send(&mut conn, Instant::now());
        while !conn.client.conn().is_handshake_confirmed() {
            conn.wait(Instant::now() + TIMEOUT).unwrap();
            conn.drive(Instant::now(), |_, _| {}).unwrap();
        }
        let mut now = Instant::now() + Duration::from_secs(10);
        let mut chances = 0;
        while conn.drive(now, |_, _| {}).is_ok() {
            chances += 1;
            now = conn.wake_by().unwrap();
        }
        assert!(
            chances >= 2,
            "{}: 깨어난 뒤 {chances}번 묻고 서버를 버렸습니다",
            protocol.name()
        );
    }
}

#[test]
fn a_connection_no_query_waits_on_sends_no_ping() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn, &upstream).unwrap();
        let pings = conn.pings;
        let later = Instant::now() + Duration::from_secs(10);
        conn.drive(later, |_, _| {}).unwrap();
        assert_eq!(conn.pings, pings, "{}", protocol.name());
    }
}

#[test]
fn an_acknowledgment_read_late_does_not_lengthen_the_round_trip() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        exchange_with(protocol, &upstream, TIMEOUT).unwrap();
        let key = key(protocol, &upstream);
        POOL.with_borrow_mut(|pool| {
            let conn = pool.get_mut(&key).unwrap();
            conn.client.conn_mut().ping();
            conn.flush(Instant::now()).unwrap();
            assert!(poll::readable(conn.socket(), TIMEOUT).unwrap());
            // As if it had been idle for that long.
            conn.created -= Duration::from_secs(20);
        });
        exchange_with(protocol, &upstream, TIMEOUT).unwrap();
        assert_eq!(connections(&upstream), 1, "{}", protocol.name());
        let rtt = POOL.with_borrow(|pool| pool[&key].rtt());
        assert!(
            rtt < Duration::from_secs(1),
            "{}: 쉰 시간을 왕복 시간으로 셌습니다: {rtt:?}",
            protocol.name()
        );
    }
}

#[test]
fn a_slow_revocation_check_does_not_lengthen_the_round_trip() {
    const SPENT: Duration = Duration::from_secs(20);
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        crate::trust::set_revocation_hook(Box::new(|_, _| Ok(())));
        let mut conn = connect(protocol, &upstream);
        crate::trust::clear_revocation_hook();
        // Driven that far behind until the check, as if the check took that long.
        conn.created -= SPENT;
        let asked = send(&mut conn, Instant::now() - SPENT);
        while conn.checking().is_none() {
            assert!(poll::readable(conn.socket(), TIMEOUT).unwrap());
            conn.drive(Instant::now() - SPENT, |_, _| {}).unwrap();
        }
        assert!(!conn.is_up());
        answer_on(&mut conn, asked, Instant::now);
        let rtt = conn.rtt();
        assert!(
            rtt < Duration::from_secs(1),
            "{}: 폐기 확인에 걸린 시간을 왕복 시간으로 셌습니다: {rtt:?}",
            protocol.name()
        );
    }
}

#[test]
fn a_connection_stands_still_while_its_server_is_checked() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let (pass, passes) = channel::<()>();
        let passes = Mutex::new(passes);
        crate::trust::set_revocation_hook(Box::new(move |_, _| {
            let _ = passes.lock().unwrap().recv();
            Ok(())
        }));
        let mut conn = connect(protocol, &upstream);
        crate::trust::clear_revocation_hook();
        let asked = send(&mut conn, Instant::now());
        while conn.checking().is_none() {
            assert!(poll::readable(conn.socket(), TIMEOUT).unwrap());
            conn.drive(Instant::now(), |_, _| {}).unwrap();
        }
        assert_eq!(conn.wake_by(), None);
        let elsewhere = lose(&conn);
        conn.flush(Instant::now()).unwrap();
        let sent = poll::readable(&elsewhere, Duration::from_millis(100)).unwrap();
        let name = protocol.name();
        assert!(!sent, "{name}: 확인하지 않은 서버에 패킷을 보냈습니다");
        conn.socket().connect(upstream.addr).unwrap();
        drop(pass);
        answer_on(&mut conn, asked, Instant::now);
    }
}

#[test]
fn a_connection_starts_over_with_its_own_clock_and_pings() {
    let upstream = serve(Protocol::Doq, answer_all);
    let bind = outgoing_bind(upstream.addr);
    let config = || tickets::client_config(upstream.addr, Encryption::Doq);
    let now = Instant::now();
    let mut conn = QuicConn::open_unauthenticated(bind, upstream.addr, config(), now).unwrap();
    ask(&mut conn, &upstream).unwrap();
    // As if it had been open that long, and its server silent.
    conn.created -= Duration::from_secs(60);
    conn.pings = (2, 1);
    let now = Instant::now();
    conn.reconnect(bind, upstream.addr, config(), now).unwrap();
    assert_eq!((conn.clock(now), conn.pings), (0, (0, 0)));
    assert_eq!(told(&upstream), (doq::NO_ERROR, None));
    ask(&mut conn, &upstream).unwrap();
    assert_eq!(connections(&upstream), 2);
}

#[test]
fn a_datagram_longer_than_any_packet_leaves_the_connection_up() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        let port = conn.socket().local_addr().unwrap().port();
        let longer = [0; 2 * MAX_RECV_UDP_PAYLOAD as usize];
        upstream
            .sock
            .send_to(&longer, (Ipv4Addr::LOCALHOST, port))
            .unwrap();
        let answer = ask(&mut conn, &upstream);
        assert!(answer.is_ok(), "{}: {answer:?}", protocol.name());
    }
}

#[test]
fn a_connection_that_let_a_query_time_out_is_not_kept() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, |query, arrival| match arrival.connection {
            1 => Act::Hold,
            _ => answer_all(query, arrival),
        });
        let timed_out = exchange_with(protocol, &upstream, Duration::from_millis(300));
        assert_eq!(timed_out.err(), Some(ForwardError::Timeout));
        let answer = exchange_with(protocol, &upstream, TIMEOUT);
        assert!(answer.is_ok(), "{}: {answer:?}", protocol.name());
    }
}

#[test]
fn a_connection_dropped_with_its_thread_tells_the_server() {
    for (protocol, no_error) in [(Protocol::Doq, 0x0), (Protocol::Doh3, 0x100)] {
        let upstream = serve(protocol, answer_all);
        let forwarder = forwarder_to(protocol, &upstream);
        thread::spawn(move || forwarder.resolve(&query("bye.test")).unwrap())
            .join()
            .unwrap();
        assert_eq!(told(&upstream), (no_error, None), "{}", protocol.name());
    }
}

#[test]
fn an_answer_to_another_question_closes_the_connection() {
    for (protocol, protocol_error) in [(Protocol::Doq, 0x2), (Protocol::Doh3, 0x101)] {
        let upstream = serve(protocol, |asked, _| {
            let mut other = asked.clone();
            other.questions = query("other.test").questions;
            Act::Answer(answer_for(&other, ADDRESS))
        });
        let result = exchange_with(protocol, &upstream, TIMEOUT);
        assert_eq!(result.err(), Some(ForwardError::BadResponse));
        assert_eq!(
            told(&upstream),
            (protocol_error, None),
            "{}",
            protocol.name()
        );
        assert_eq!(connections(&upstream), 1, "{}", protocol.name());
    }
}

#[test]
fn a_query_that_cannot_go_out_closes_with_an_internal_error() {
    for (protocol, cancelled, internal_error) in [
        (Protocol::Doq, doq::REQUEST_CANCELLED, 0x1),
        (Protocol::Doh3, h3::H3_REQUEST_CANCELLED, 0x102),
    ] {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn, &upstream).unwrap();
        // Ends the stream the next query would take.
        conn.client.conn_mut().reset_stream(4, cancelled).unwrap();
        let result = ask(&mut conn, &upstream);
        assert!(matches!(result, Err(ForwardError::Io(_))), "{result:?}");
        drop(conn);
        assert_eq!(
            told(&upstream),
            (internal_error, None),
            "{}",
            protocol.name()
        );
    }
}

#[test]
fn a_connection_made_under_another_trust_store_is_not_used() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let trusting = forwarder_to(protocol, &upstream);
        trusting.resolve(&query("trusted.test")).unwrap();
        let wary = forwarder_to(protocol, &upstream).with_trust(Arc::new(TrustStore::empty()));
        assert!(wary.resolve(&query("untrusted.test")).is_err());
        // The unknown_ca alert as a CRYPTO_ERROR.
        assert_eq!(told(&upstream).0, 0x100 + 48, "{}", protocol.name());
    }
}

#[test]
fn a_new_revocation_policy_is_enforced_before_the_next_query() {
    for protocol in PROTOCOLS {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        let upstream = serve(protocol, move |query, arrival| {
            counted.store(arrival.queries, Ordering::Relaxed);
            answer_all(query, arrival)
        });
        let forwarder = forwarder_to(protocol, &upstream);
        forwarder.resolve(&query("before.test")).unwrap();
        crate::trust::set_revocation_hook(Box::new(|chain, host| {
            assert!(!chain.is_empty() && host == "dns.test");
            Err("폐기됨".to_string())
        }));
        let result = forwarder.resolve(&query("after.test"));
        crate::trust::clear_revocation_hook();
        assert!(result.is_err(), "{result:?}");
        // The certificate_unknown alert as a CRYPTO_ERROR.
        let (code, frame) = told(&upstream);
        assert_eq!(code, 0x100 + 46, "{}", protocol.name());
        assert!(frame.is_some(), "전송 계층의 종료가 아닙니다");
        assert_eq!(
            asked.load(Ordering::Relaxed),
            1,
            "{}: 폐기된 인증서의 서버에 질의를 보냈습니다",
            protocol.name()
        );
    }
}

#[test]
fn a_connection_that_resumes_is_not_checked_for_revocation_again() {
    for protocol in PROTOCOLS {
        let checks = Arc::new(AtomicUsize::new(0));
        let counted = checks.clone();
        crate::trust::set_revocation_hook(Box::new(move |_, _| {
            counted.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }));
        let upstream = serve(protocol, answer_all);
        for resumed in [false, true] {
            let mut conn = connect(protocol, &upstream);
            ask(&mut conn, &upstream).unwrap();
            assert_eq!(conn.client.conn().is_resumed(), resumed);
        }
        crate::trust::clear_revocation_hook();
        assert_eq!(checks.load(Ordering::Relaxed), 1, "{}", protocol.name());
    }
}

#[test]
fn a_new_connection_resumes_without_early_data() {
    for protocol in PROTOCOLS {
        let early = Arc::new(AtomicUsize::new(0));
        let counted = early.clone();
        let upstream = serve(protocol, move |query, arrival| {
            counted.fetch_add(usize::from(arrival.early), Ordering::Relaxed);
            answer_all(query, arrival)
        });
        for resumed in [false, true] {
            let mut conn = connect(protocol, &upstream);
            ask(&mut conn, &upstream).unwrap();
            assert_eq!(
                conn.client.conn().is_resumed(),
                resumed,
                "{}",
                protocol.name()
            );
        }
        assert_eq!(
            early.load(Ordering::Relaxed),
            0,
            "{}: 질의가 0-RTT 로 나갔습니다",
            protocol.name()
        );
    }
}

#[test]
fn session_cache_drops_expired_tickets_and_keeps_every_upstream() {
    let session = |obtained_at_ms, lifetime_secs| TlsSession {
        server_name: "dns.example".to_string(),
        suite: 0x1301,
        psk: vec![1; 32],
        ticket: vec![2; 32],
        lifetime_secs,
        age_add: 0,
        max_early_data: 0,
        alpn: Some(b"h3".to_vec()),
        server_transport_params: Vec::new(),
        obtained_at_ms,
    };
    let key = |port| Key {
        addr: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        name: "dns.example".to_string(),
        protocol: Protocol::Doh3,
        scope: tls_cache_scope(&TrustStore::empty()),
    };
    let mut sessions = HashMap::from([(key(1), session(0, 1))]);
    let upstreams = 1_000;
    for port in 2..upstreams + 2 {
        let fresh = session(u64::from(port), 3600);
        cache_session(&mut sessions, key(port), fresh, 2_000);
    }
    assert_eq!(
        sessions.len(),
        usize::from(upstreams),
        "업스트림마다 받은 티켓이 남아야 합니다"
    );
    assert!(!sessions.contains_key(&key(1)), "만료된 티켓이 남았습니다");
}

#[test]
fn a_goaway_moves_the_next_query_to_a_new_connection() {
    let upstream = serve(Protocol::Doh3, |query, _| {
        Act::AnswerAndGoAway(answer_for(query, ADDRESS))
    });
    for _ in 0..2 {
        exchange_with(Protocol::Doh3, &upstream, TIMEOUT).unwrap();
    }
    assert_eq!(connections(&upstream), 2);
    assert_eq!(told(&upstream), (0x100, None));
}

#[test]
fn a_request_the_server_leaves_unprocessed_is_asked_again_at_once() {
    // The second on a connection kept from the first, then the first on a new one.
    for refused in [2, 1] {
        let upstream = serve(Protocol::Doh3, move |query, arrival| {
            if arrival.queries == refused {
                Act::Refuse
            } else {
                answer_all(query, arrival)
            }
        });
        let asked = Instant::now();
        for _ in 0..2 {
            exchange_with(Protocol::Doh3, &upstream, TIMEOUT).unwrap();
        }
        let waited = asked.elapsed();
        assert!(waited < EARLY, "{waited:?}");
        assert_eq!(connections(&upstream), 2);
    }
}

#[test]
fn a_stream_the_server_resets_fails_only_its_query() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, |query, arrival| match arrival.queries {
            1 => Act::Reset,
            _ => answer_all(query, arrival),
        });
        let reset = exchange_with(protocol, &upstream, TIMEOUT);
        let error = format!("{} server reset the request stream", protocol.name());
        assert_eq!(reset.err(), Some(ForwardError::Io(error)));
        exchange_with(protocol, &upstream, TIMEOUT).unwrap();
        assert_eq!(
            connections(&upstream),
            1,
            "{}: 스트림 하나 때문에 연결을 버렸습니다",
            protocol.name()
        );
    }
}

#[test]
fn an_error_page_fails_only_its_query() {
    // The second is longer than a DNS message.
    for size in [22, 200 * 1024] {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        let upstream = serve(Protocol::Doh3, move |_, arrival| {
            counted.store(arrival.queries, Ordering::Relaxed);
            Act::Page(b"404", vec![b'x'; size])
        });
        for _ in 0..2 {
            let result = exchange_with(Protocol::Doh3, &upstream, TIMEOUT);
            let status = "DoH3 non-200 status: 404".to_string();
            assert_eq!(result.err(), Some(ForwardError::Io(status)));
        }
        assert_eq!(
            asked.load(Ordering::Relaxed),
            2,
            "오류 상태를 받은 질의를 다시 보냈습니다 (본문 {size} 바이트)"
        );
        assert_eq!(
            connections(&upstream),
            1,
            "오류 상태를 받은 연결을 버렸습니다 (본문 {size} 바이트)"
        );
    }
}

#[test]
fn a_success_status_without_a_dns_message_closes_the_connection() {
    let upstream = serve(Protocol::Doh3, |_, _| Act::Page(b"200", b"<html>".to_vec()));
    let result = exchange_with(Protocol::Doh3, &upstream, TIMEOUT);
    assert_eq!(result.err(), Some(ForwardError::BadResponse));
    assert_eq!(told(&upstream), (0x101, None));
}

fn answers_example_com(upstream: Upstream) {
    let answer = Forwarder::with_upstreams(vec![upstream], Duration::from_secs(8))
        .resolve(&query("example.com"))
        .unwrap();
    let is_address = |record: &onetdns_proto::Record| matches!(record.rdata, RData::A(_));
    assert!(answer.answers.iter().any(is_address), "{answer:?}");
}

#[test]
#[ignore = "네트워크 필요(AdGuard DoQ 실서버 상호운용성 테스트)"]
fn doq_live_adguard() {
    let addr = SocketAddr::from(([94, 140, 14, 14], 853));
    answers_example_com(Upstream::doq(addr, "dns.adguard-dns.com"));
}

#[test]
#[ignore = "네트워크 필요(Cloudflare DoH3 실서버 상호운용성 테스트)"]
fn doh3_live_cloudflare() {
    let addr = SocketAddr::from(([1, 1, 1, 1], 443));
    answers_example_com(Upstream::doh3(addr, "cloudflare-dns.com", "/dns-query"));
}
