use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use onetdns_core::test_time::WAIT;
use onetdns_proto::{RData, QUERY_PADDING_BLOCK};

use crate::connect::outgoing_bind;
use crate::forwarder::Forwarder;
use crate::opportunistic::{tickets, Encryption};
use crate::reactor::ForwardReactor;
use crate::testing::quic::{quic_upstream, slow_upstream, Act, Arrival, QuicUpstream};
use crate::testing::reactor::Lane;
use crate::testing::{answer_for, padded, query};
use crate::trust::tls_cache_scope;
use crate::upstream::Upstream;

const DOH3: Protocol = Protocol::Http3(None);
const PROTOCOLS: [Protocol; 2] = [Protocol::Doq, DOH3];
const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 44);
const TIMEOUT: Duration = Duration::from_secs(30);
const EARLY: Duration = Duration::from_secs(10);

impl QuicConn {
    pub(crate) fn is_acknowledged(&self) -> bool {
        self.client.conn().bytes_in_flight() == 0
    }
}

fn serve(
    protocol: Protocol,
    act: impl FnMut(&Message, &Arrival) -> Act + Send + 'static,
) -> QuicUpstream {
    quic_upstream(protocol.alpn(), "dns.test", act)
}

fn answer_all(query: &Message, _: &Arrival) -> Act {
    Act::Answer(answer_for(query, ADDRESS))
}

fn lane_to(protocol: Protocol, upstream: &QuicUpstream) -> Lane {
    lane_within(TIMEOUT, protocol, upstream)
}

fn lane_within(limit: Duration, protocol: Protocol, upstream: &QuicUpstream) -> Lane {
    let forwarder = forwarder_to(protocol, upstream.addr, limit);
    forwarder.with_trust(upstream.trust.clone()).on_a_lane()
}

fn forwarder_to(protocol: Protocol, addr: SocketAddr, limit: Duration) -> Forwarder {
    let server = match protocol {
        Protocol::Doq => Upstream::doq(addr, "dns.test"),
        Protocol::Http3(_) => Upstream::doh3(addr, "dns.test", "/dns-query"),
    };
    Forwarder::with_upstreams(vec![server], limit)
}

fn connect(protocol: Protocol, upstream: &QuicUpstream) -> QuicConn {
    resume(protocol, upstream, None)
}

fn resume(protocol: Protocol, upstream: &QuicUpstream, session: Option<TlsSession>) -> QuicConn {
    let (addr, name) = (upstream.addr, Arc::from("dns.test"));
    let scope = tls_cache_scope(&upstream.trust);
    let cfg = scope.client_config(&name, protocol.alpn(), &upstream.trust, session);
    let tls = (cfg, scope.clearance(&name));
    QuicConn::open(outgoing_bind(addr), addr, protocol, tls, Instant::now()).unwrap()
}

fn ask(conn: &mut QuicConn) -> Result<Message, ForwardError> {
    let request = query("asked.test");
    let stream = conn.send(&padded(&request), "dns.test", "/dns-query")?;
    conn.flush(Instant::now())?;
    take_answer(conn, (stream, request), Instant::now)
}

fn send(conn: &mut QuicConn, now: Instant) -> (u64, Message) {
    let request = query("asked.test");
    let sent = conn.send(&padded(&request), "dns.test", "/dns-query");
    conn.flush(now).unwrap();
    (sent.unwrap(), request)
}

fn wait(conn: &QuicConn, now: Instant, until: Instant) {
    let by = conn.wake_by().map_or(until, |at| at.min(until));
    let left = by.saturating_duration_since(now);
    match conn.checking() {
        Some(check) => poll::readable(check, left).unwrap(),
        None => poll::readable(conn.socket(), left).unwrap(),
    };
}

fn take_answer(
    conn: &mut QuicConn,
    (stream, request): (u64, Message),
    clock: impl Fn() -> Instant,
) -> Result<Message, ForwardError> {
    let limit = clock() + TIMEOUT;
    loop {
        if let Some(answer) = conn.poll_answer(stream, &request, clock()) {
            return answer.map_err(|lost| lost.error)?;
        }
        let name = conn.client.protocol().name();
        assert!(clock() < limit, "{name}: 답이 오지 않았습니다");
        wait(conn, clock(), limit);
    }
}

fn running_from(now: Instant) -> impl Fn() -> Instant {
    let began = Instant::now();
    move || now + began.elapsed()
}

fn answer_on(conn: &mut QuicConn, asked: (u64, Message), clock: impl Fn() -> Instant) -> Message {
    take_answer(conn, asked, clock).unwrap()
}

fn lose(conn: &QuicConn) -> UdpSocket {
    let elsewhere = udp::bind(([127, 0, 0, 1], 0)).unwrap();
    elsewhere.set_nonblocking(true).unwrap();
    let addr = elsewhere.local_addr().unwrap();
    conn.socket().connect(addr).unwrap();
    elsewhere
}

fn lost_queries(elsewhere: &UdpSocket) -> usize {
    let mut datagram = [0; 1_500];
    let lost = std::iter::from_fn(|| elsewhere.recv(&mut datagram).ok());
    lost.filter(|len| *len > usize::from(QUERY_PADDING_BLOCK))
        .count()
}

fn meet(conn: &mut QuicConn) {
    conn.flush(Instant::now()).unwrap();
    while !conn.client.conn().is_handshake_confirmed() {
        wait(conn, Instant::now(), Instant::now() + TIMEOUT);
        conn.drive(Instant::now(), |_, _| {}).unwrap();
    }
}

fn pass(conn: &mut QuicConn, mut now: Instant, until: Instant) {
    while now < until {
        let due = conn.wake_by().unwrap();
        assert!(due > now, "지난 시한이 남았습니다");
        now = due.min(until);
        conn.drive(now, |_, _| {}).unwrap();
    }
}

fn ask_while_cut_off(conn: &mut QuicConn, upstream: &QuicUpstream) {
    let elsewhere = lose(conn);
    let now = Instant::now();
    let asked = send(conn, now);
    pass(conn, now, now + Duration::from_secs(5));
    drop(elsewhere);
    conn.socket().connect(upstream.addr).unwrap();
    let now = conn.wake_by().unwrap();
    answer_on(conn, asked, running_from(now));
}

fn connections(upstream: &QuicUpstream) -> usize {
    upstream.connections.load(Ordering::Relaxed)
}

fn told(upstream: &QuicUpstream) -> (u64, Option<u64>) {
    let close = upstream
        .closes
        .recv_timeout(WAIT)
        .expect("클라이언트가 종료를 알리지 않았습니다");
    (close.error_code, close.frame_type)
}

fn server_of_another_version() -> SocketAddr {
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0; 1500];
        while let Ok((_, peer)) = sock.recv_from(&mut buf) {
            let (dcid, rest) = buf[5..].split_at(1 + usize::from(buf[5]));
            let scid = &rest[..1 + usize::from(rest[0])];
            let refusal = [b"\xc0\0\0\0\0", scid, dcid, b"\x6b\x33\x43\xcf"];
            let _ = sock.send_to(&refusal.concat(), peer);
        }
    });
    addr
}

#[test]
fn a_server_without_our_version_fails_a_query_at_once() {
    for protocol in PROTOCOLS {
        let forwarder = forwarder_to(protocol, server_of_another_version(), TIMEOUT);
        let failed = forwarder.on_a_lane().resolve(&query("asked.test"));
        let why = "QUIC handshake failed: Server does not support QUIC version 1";
        assert_eq!(failed.unwrap_err(), ForwardError::Io(why.into()));
    }
}

#[test]
fn queries_to_a_server_go_over_one_connection() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let lane = lane_to(protocol, &upstream);
        for _ in 0..3 {
            let answer = lane.resolve(&query("asked.test")).unwrap();
            assert_eq!(answer.answers[0].rdata, RData::A(ADDRESS));
            lane.pass(Duration::from_millis(120));
        }
        assert_eq!(connections(&upstream), 1, "{}", protocol.name());
    }
}

#[test]
fn a_query_lost_twice_on_the_way_is_answered_on_its_connection() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn).unwrap();
        let elsewhere = lose(&conn);
        let mut now = Instant::now();
        let asked = send(&mut conn, now);
        let mut lost = lost_queries(&elsewhere);
        while lost < 2 {
            now = conn.wake_by().unwrap();
            conn.drive(now, |_, _| {}).unwrap();
            lost += lost_queries(&elsewhere);
        }
        drop(elsewhere);
        conn.socket().connect(upstream.addr).unwrap();
        answer_on(&mut conn, asked, running_from(now));
    }
}

#[test]
fn a_handshake_is_tried_until_it_gets_through() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask_while_cut_off(&mut conn, &upstream);
    }
}

#[test]
fn a_connection_sends_no_ping_before_the_handshake_is_done() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        let _elsewhere = lose(&conn);
        let now = Instant::now();
        send(&mut conn, now);
        pass(&mut conn, now, now + Duration::from_secs(5));
        assert_eq!(conn.pings, (0, 0), "{}", protocol.name());
    }
}

#[test]
fn a_server_quiet_for_three_ptos_is_gone() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn).unwrap();
        let _elsewhere = lose(&conn);
        let now = Instant::now();
        conn.drive(now, |_, _| {}).unwrap();
        send(&mut conn, now);
        let quic = conn.client.conn();
        let quiet = Duration::from_millis(quic.last_activity_ms() + 3 * quic.base_pto_ms());
        let gone = conn.created + quiet;
        pass(&mut conn, now, gone - Duration::from_millis(1));
        let result = conn.drive(gone, |_, _| {});
        assert!(result.is_err(), "{}", protocol.name());
    }
}

#[test]
fn a_connection_that_never_answered_outlasts_a_silence() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        meet(&mut conn);
        ask_while_cut_off(&mut conn, &upstream);
        assert_eq!(connections(&upstream), 1, "{}", protocol.name());
    }
}

#[test]
fn a_kept_connection_whose_server_went_away_gives_way_to_a_new_one() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, |query, _| {
            Act::AnswerAndVanish(answer_for(query, ADDRESS))
        });
        let lane = lane_to(protocol, &upstream);
        lane.resolve(&query("first.test")).unwrap();
        lane.resolve_by(&query("second.test"), |reactor| {
            reactor.pass_until(EARLY, ForwardReactor::is_connecting)
        })
        .unwrap();
        assert_eq!(connections(&upstream), 2, "{}", protocol.name());
    }
}

#[test]
fn a_server_gone_before_any_answer_has_until_the_deadline() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, |query, arrival| match arrival.connection {
            1 => Act::Vanish,
            _ => answer_all(query, arrival),
        });
        let lane = lane_within(EARLY, protocol, &upstream);
        let tick = Duration::from_millis(1);
        let result = lane.resolve_by(&query("gone.test"), |reactor| {
            reactor.wait_for(ForwardReactor::is_settled);
            assert_eq!(reactor.pass(EARLY - tick), 0);
            reactor.pass(tick)
        });
        assert!(matches!(result, Err(ForwardError::Timeout)), "{result:?}");
        lane.resolve(&query("next.test")).unwrap();
        assert_eq!(connections(&upstream), 2, "{}", protocol.name());
    }
}

#[test]
fn a_slow_answer_arrives_on_the_connection_that_asked() {
    for protocol in PROTOCOLS {
        let answers = Arc::new(AtomicBool::new(false));
        let upstream = slow_upstream(protocol.alpn(), ADDRESS, answers.clone());
        let lane = lane_to(protocol, &upstream);
        let (answer, _) = lane
            .resolve_by(&query("slow.test"), |reactor| {
                assert_eq!(reactor.pass_settled(EARLY), 0);
                answers.store(true, Ordering::Relaxed);
                reactor.pass_settled(EARLY)
            })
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
        let upstream = serve(protocol, |query, _| {
            Act::AnswerAndVanish(answer_for(query, ADDRESS))
        });
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn).unwrap();
        send(&mut conn, Instant::now());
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
        ask(&mut conn).unwrap();
        let pings = conn.pings;
        let later = Instant::now() + Duration::from_secs(10);
        conn.drive(later, |_, _| {}).unwrap();
        assert_eq!(conn.pings, pings, "{}", protocol.name());
    }
}

#[test]
fn a_connection_put_aside_owes_its_server_no_acknowledgment() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        let soon = Instant::now() + TIMEOUT / 2;
        let wakes_soon = |conn: &QuicConn| conn.wake_by().is_some_and(|at| at < soon);
        while !(conn.answered && conn.is_acknowledged() && wakes_soon(&conn)) {
            assert!(Instant::now() < soon, "답의 ACK 를 미루지 않았습니다");
            ask(&mut conn).unwrap();
        }
        assert!(conn.rest(Instant::now()));
        assert!(!wakes_soon(&conn), "{}", protocol.name());
    }
}

#[test]
fn a_connection_that_cannot_send_is_not_put_aside() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn).unwrap();
        conn.sock = upstream::udp((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        conn.client.conn_mut().ping();
        assert!(!conn.rest(Instant::now()), "{}", protocol.name());
    }
}

const SPENT: Duration = Duration::from_secs(20);

#[test]
fn an_acknowledgment_read_late_does_not_lengthen_the_round_trip() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn).unwrap();
        conn.client.conn_mut().ping();
        conn.flush(Instant::now()).unwrap();
        assert!(poll::readable(conn.socket(), TIMEOUT).unwrap());
        conn.created -= SPENT;
        assert!(conn.still_open(Instant::now()));
        ask(&mut conn).unwrap();
        let rtt = conn.rtt();
        assert!(
            rtt < SPENT / 2,
            "{}: 쉰 시간을 왕복 시간으로 셌습니다: {rtt:?}",
            protocol.name()
        );
    }
}

#[test]
fn a_slow_revocation_check_does_not_lengthen_the_round_trip() {
    for protocol in PROTOCOLS {
        let upstream = serve(protocol, answer_all);
        crate::trust::set_revocation_hook(Box::new(|_, _| Ok(())));
        let mut conn = connect(protocol, &upstream);
        crate::trust::clear_revocation_hook();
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
            rtt < SPENT / 2,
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
    let tls = (config(), Clearance::Given);
    let now = Instant::now();
    let mut conn = QuicConn::open(bind, upstream.addr, Protocol::Doq, tls, now).unwrap();
    ask(&mut conn).unwrap();
    conn.created -= Duration::from_secs(60);
    conn.pings = (2, 1);
    let now = Instant::now();
    conn.reconnect(bind, upstream.addr, config(), now).unwrap();
    assert_eq!((conn.clock(now), conn.pings), (0, (0, 0)));
    assert!(!conn.answered);
    assert_eq!(told(&upstream), (doq::NO_ERROR, None));
    ask(&mut conn).unwrap();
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
        let answer = ask(&mut conn);
        assert!(answer.is_ok(), "{}: {answer:?}", protocol.name());
    }
}

#[test]
fn a_connection_dropped_with_its_thread_tells_the_server() {
    for (protocol, no_error) in [(Protocol::Doq, 0x0), (DOH3, 0x100)] {
        let upstream = serve(protocol, answer_all);
        let lane = lane_to(protocol, &upstream);
        lane.resolve(&query("bye.test")).unwrap();
        drop(lane);
        assert_eq!(told(&upstream), (no_error, None), "{}", protocol.name());
    }
}

#[test]
fn an_answer_to_another_question_closes_the_connection() {
    for (protocol, protocol_error) in [(Protocol::Doq, 0x2), (DOH3, 0x101)] {
        let upstream = serve(protocol, |asked, _| {
            let mut other = asked.clone();
            other.question = query("other.test").question;
            Act::Answer(answer_for(&other, ADDRESS))
        });
        let result = lane_to(protocol, &upstream).resolve(&query("asked.test"));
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
        (DOH3, h3::H3_REQUEST_CANCELLED, 0x102),
    ] {
        let upstream = serve(protocol, answer_all);
        let mut conn = connect(protocol, &upstream);
        ask(&mut conn).unwrap();
        conn.client.conn_mut().reset_stream(4, cancelled).unwrap();
        let result = ask(&mut conn);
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
fn a_new_revocation_policy_is_enforced_before_the_next_query() {
    for protocol in PROTOCOLS {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        let upstream = serve(protocol, move |query, arrival| {
            counted.store(arrival.queries, Ordering::Relaxed);
            answer_all(query, arrival)
        });
        let lane = lane_to(protocol, &upstream);
        lane.resolve(&query("before.test")).unwrap();
        crate::trust::set_revocation_hook(Box::new(|chain, host| {
            assert!(!chain.is_empty() && host == "dns.test");
            Err("폐기됨".to_string())
        }));
        let result = lane.resolve(&query("after.test"));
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
        let mut session = None;
        for resumed in [false, true] {
            let mut conn = resume(protocol, &upstream, session);
            ask(&mut conn).unwrap();
            assert_eq!(conn.client.conn().is_resumed(), resumed);
            session = conn.take_session();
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
        let mut session = None;
        for resumed in [false, true] {
            let mut conn = resume(protocol, &upstream, session);
            ask(&mut conn).unwrap();
            let seen = conn.client.conn().is_resumed();
            assert_eq!(seen, resumed, "{}", protocol.name());
            session = conn.take_session();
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
fn a_goaway_moves_the_next_query_to_a_new_connection() {
    let upstream = serve(DOH3, |query, _| {
        Act::AnswerAndGoAway(answer_for(query, ADDRESS))
    });
    let lane = lane_to(DOH3, &upstream);
    for _ in 0..2 {
        lane.resolve(&query("asked.test")).unwrap();
    }
    assert_eq!(connections(&upstream), 2);
    assert_eq!(told(&upstream), (0x100, None));
}

#[test]
fn a_request_the_server_leaves_unprocessed_is_asked_again_at_once() {
    for refused in [2, 1] {
        let upstream = serve(DOH3, move |query, arrival| {
            if arrival.queries == refused {
                Act::Refuse
            } else {
                answer_all(query, arrival)
            }
        });
        let lane = lane_to(DOH3, &upstream);
        for _ in 0..2 {
            lane.resolve(&query("asked.test")).unwrap();
        }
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
        let lane = lane_to(protocol, &upstream);
        let reset = lane.resolve(&query("asked.test"));
        let error = format!("{} server reset the request stream", protocol.name());
        assert_eq!(reset.err(), Some(ForwardError::Io(error)));
        lane.resolve(&query("asked.test")).unwrap();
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
    for size in [22, 200 * 1024] {
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        let upstream = serve(DOH3, move |_, arrival| {
            counted.store(arrival.queries, Ordering::Relaxed);
            Act::Page(b"404", vec![b'x'; size])
        });
        let lane = lane_to(DOH3, &upstream);
        for _ in 0..2 {
            let result = lane.resolve(&query("asked.test"));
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
    let upstream = serve(DOH3, |_, _| Act::Page(b"200", b"<html>".to_vec()));
    let result = lane_to(DOH3, &upstream).resolve(&query("asked.test"));
    assert_eq!(result.err(), Some(ForwardError::BadResponse));
    assert_eq!(told(&upstream), (0x101, None));
}

fn answers_example_com(upstream: Upstream) {
    let answer = Forwarder::with_upstreams(vec![upstream], Duration::from_secs(8))
        .on_a_lane()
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
