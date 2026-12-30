use super::*;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::thread;

use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_proto::{Name, RData, RecordType};
use onetdns_quic::params::TransportParams;
use onetdns_quic::{Connection, H3Connection};

use crate::forwarder::Forwarder;
use crate::quicdrive::random_cid;
use crate::testing::answer_for;
use crate::testing::quic::{
    cancel_first_query_stream, quic_server_config, quic_upstream, send_goaway, slow_upstream, Act,
};
use crate::upstream::Upstream;
use std::collections::HashMap;

/// Upstream with a self-signed certificate.
fn doh3_server(ip: Ipv4Addr) -> (SocketAddr, Arc<TrustStore>) {
    let (addr, trust, _peers) = doh3_server_ex(ip, false);
    (addr, trust)
}

/// Answers with `ip`; with `one_shot`, once per connection and then nothing more. Also returns
/// the number of connections made.
fn doh3_server_ex(ip: Ipv4Addr, one_shot: bool) -> (SocketAddr, Arc<TrustStore>, Arc<AtomicUsize>) {
    let upstream = quic_upstream(b"h3", "dns.test", move |query, _| {
        let answer = answer_for(query, ip);
        if one_shot {
            Act::AnswerAndVanish(answer)
        } else {
            Act::Answer(answer)
        }
    });
    (upstream.addr, upstream.trust, upstream.connections)
}

fn q(id: u16, name: &str) -> Message {
    Message::query(id, Name::from_str(name).unwrap(), RecordType::A)
}

/// Echoes the question with no answer records.
fn answer_in_kind(req: &Message) -> Message {
    let mut m = Message::default();
    m.header.id = req.header.id;
    m.header.response = true;
    m.questions = req.questions.clone();
    m
}

/// Answers a different name than asked.
fn answer_other_question(req: &Message) -> Message {
    let mut m = answer_in_kind(req);
    m.questions = q(req.header.id, "other.test").questions;
    m
}

/// Upstream that collects the close reasons the client reports. `answer` builds the reply to
/// each query. Returns the server address, a trust store for its certificate, and a receiver of
/// each connection's close reasons.
fn doh3_close_recorder(
    answer: fn(&Message) -> Message,
) -> (
    SocketAddr,
    Arc<TrustStore>,
    std::sync::mpsc::Receiver<onetdns_quic::PeerClose>,
) {
    let upstream = quic_upstream(b"h3", "dns.test", move |query, _| {
        Act::Answer(answer(query))
    });
    (upstream.addr, upstream.trust, upstream.closes)
}

const DATA_FRAME: u64 = 0x00;
const HEADERS_FRAME: u64 = 0x01;

/// What a web server that does not know the DoH path sends instead of a DNS message.
const HTML_PAGE: &[u8] = b"<html>no DNS here</html>";

/// Answers with an HTML page instead of a DNS message.
fn answer_with_html_page(h3c: &mut H3Connection, sid: u64, status: &[u8], page: &[u8]) {
    let headers: [(&[u8], &[u8]); 2] = [(b":status", status), (b"content-type", b"text/html")];
    let mut section = Vec::new();
    onetdns_quic::qpack::encode_field_section(&mut section, &headers);
    let mut payload = Vec::new();
    onetdns_quic::h3::encode_frame(&mut payload, HEADERS_FRAME, &section);
    onetdns_quic::h3::encode_frame(&mut payload, DATA_FRAME, page);
    h3c.conn_mut().send_stream(sid, &payload, true).unwrap();
}

/// Like doh3_close_recorder, but `respond` writes each answer itself. Also returns the number
/// of connections made.
fn doh3_close_recorder_with(
    respond: impl Fn(&mut H3Connection, u64, &Message) + Send + 'static,
) -> (
    SocketAddr,
    Arc<TrustStore>,
    Arc<AtomicUsize>,
    std::sync::mpsc::Receiver<onetdns_quic::PeerClose>,
) {
    let (scfg, trust) = quic_server_config(b"h3", "dns.test");
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let peers = Arc::new(AtomicUsize::new(0));
    let peers_ret = peers.clone();
    let (closes, reported) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut conns: HashMap<SocketAddr, H3Connection> = HashMap::new();
        let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let h3c = conns.entry(peer).or_insert_with(|| {
                peers.fetch_add(1, Ordering::Relaxed);
                H3Connection::new(Connection::new_server(
                    scfg.clone(),
                    random_cid(),
                    TransportParams {
                        initial_max_streams_uni: onetdns_quic::h3::PEER_UNI_STREAMS,
                        ..TransportParams::server_defaults()
                    },
                ))
            });
            let received = h3c.recv_datagram(&mut buf[..n], usize::MAX);
            if let Some(close) = h3c.conn_mut().peer_close().cloned() {
                conns.remove(&peer);
                if closes.send(close).is_err() {
                    return;
                }
                continue;
            }
            if received.is_err() {
                conns.remove(&peer);
                continue;
            }
            while let Some(request) = h3c.next_request() {
                let (sid, query) = (request.stream_id, request.into_wire());
                if let Ok(req) = Message::parse(&query) {
                    respond(h3c, sid, &req);
                }
            }
            let mut dg = Vec::new();
            while h3c.next_datagram(&mut dg) {
                let _ = sock.send_to(&dg, peer);
            }
        }
    });
    (addr, trust, peers_ret, reported)
}

/// Upstream that sends GOAWAY while answering. With `refuse_later`, it answers only the first
/// query on a connection; later queries get no answer but a GOAWAY saying processing stops at
/// that stream, resent whenever the socket is quiet to keep the connection alive. Without it,
/// it sends GOAWAY for the next stream and then answers. Returns the server address, trust
/// store, connection count, and a receiver of close reasons.
fn doh3_goaway_server(
    refuse_later: bool,
) -> (
    SocketAddr,
    Arc<TrustStore>,
    Arc<AtomicUsize>,
    std::sync::mpsc::Receiver<onetdns_quic::PeerClose>,
) {
    let (scfg, trust) = quic_server_config(b"h3", "dns.test");
    let sock = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = sock.local_addr().unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let peers = Arc::new(AtomicUsize::new(0));
    let peers_ret = peers.clone();
    let (closes, reported) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut conns: HashMap<SocketAddr, H3Connection> = HashMap::new();
        let mut refused: HashMap<SocketAddr, u64> = HashMap::new();
        let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                for (peer, first_unprocessed) in &refused {
                    let Some(h3c) = conns.get_mut(peer) else {
                        continue;
                    };
                    send_goaway(h3c, *first_unprocessed);
                    let mut dg = Vec::new();
                    while h3c.next_datagram(&mut dg) {
                        let _ = sock.send_to(&dg, peer);
                    }
                }
                continue;
            };
            let h3c = conns.entry(peer).or_insert_with(|| {
                peers.fetch_add(1, Ordering::Relaxed);
                H3Connection::new(Connection::new_server(
                    scfg.clone(),
                    random_cid(),
                    TransportParams {
                        initial_max_streams_uni: onetdns_quic::h3::PEER_UNI_STREAMS,
                        ..TransportParams::server_defaults()
                    },
                ))
            });
            let received = h3c.recv_datagram(&mut buf[..n], usize::MAX);
            if let Some(close) = h3c.conn_mut().peer_close().cloned() {
                conns.remove(&peer);
                refused.remove(&peer);
                if closes.send(close).is_err() {
                    return;
                }
                continue;
            }
            if received.is_err() {
                conns.remove(&peer);
                refused.remove(&peer);
                continue;
            }
            while let Some(request) = h3c.next_request() {
                let (sid, query) = (request.stream_id, request.into_wire());
                let Ok(req) = Message::parse(&query) else {
                    continue;
                };
                let answer = answer_in_kind(&req).try_encode().unwrap();
                if !refuse_later {
                    // Sent before the answer, so the client reads GOAWAY before the answer
                    // arrives.
                    send_goaway(h3c, sid + 4);
                    let _ = h3c.send_response(sid, &answer, 0);
                } else if sid == 0 {
                    let _ = h3c.send_response(sid, &answer, 0);
                } else {
                    send_goaway(h3c, sid);
                    refused.insert(peer, sid);
                }
            }
            let mut dg = Vec::new();
            while h3c.next_datagram(&mut dg) {
                let _ = sock.send_to(&dg, peer);
            }
        }
    });
    (addr, trust, peers_ret, reported)
}

#[test]
/// Once the server announces cleanup, the next query must go to a new connection; treating a
/// failed request open as an error would report the server's graceful close as our internal
/// failure.
fn doh3_goaway_moves_the_next_query_to_a_new_connection() {
    let (addr, trust, peers, closes) = doh3_goaway_server(false);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    fwd.resolve(&q(1, "first.test")).unwrap();
    assert_eq!(fwd.resolve(&q(2, "second.test")).unwrap().header.id, 2);
    assert_eq!(
        peers.load(Ordering::Relaxed),
        2,
        "GOAWAY 를 받은 연결을 다시 썼습니다"
    );
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("버린 연결이 서버에 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x100, None));
}

#[test]
/// The server never answers that request and keeps resending GOAWAY, so the give-up-on-silence
/// path never fires; without noticing GOAWAY at once, the query would spend its whole deadline
/// and fail.
fn doh3_query_refused_by_goaway_is_retried_at_once() {
    let (addr, trust, peers, closes) = doh3_goaway_server(true);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    fwd.resolve(&q(1, "first.test")).unwrap();

    let start = Instant::now();
    let second = fwd.resolve(&q(2, "second.test"));
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "GOAWAY 를 받고도 데드라인까지 기다렸습니다: {elapsed:?}, {second:?}"
    );
    assert_eq!(second.unwrap().header.id, 2);
    assert_eq!(peers.load(Ordering::Relaxed), 2);
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("버린 연결이 서버에 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x100, None));
}

#[test]
/// The request's stream has been cancelled, so the request cannot go on it. The connection is
/// dropped and the server is told of an internal failure, distinct from a normal close.
fn doh3_unsendable_request_closes_with_internal_error() {
    let (addr, trust, closes) = doh3_close_recorder(answer_in_kind);
    let deadline = Instant::now() + Duration::from_secs(5);
    let scope = crate::trust::tls_cache_scope(&trust);
    let mut conn =
        connect(addr, "dns.test", deadline, &trust, scope).expect("업스트림에 연결하지 못했습니다");
    cancel_first_query_stream(conn.h3.conn_mut(), onetdns_quic::h3::H3_REQUEST_CANCELLED);
    let request = q(1, "stuck.test");
    let wire = request.try_encode().unwrap();
    let result = roundtrip(
        &mut conn,
        "dns.test",
        "/dns-query",
        &wire,
        &request,
        deadline,
    )
    .map_err(|lost| lost.error);
    assert!(matches!(result, Err(ForwardError::Io(_))), "{result:?}");
    drop(conn);
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("클라이언트가 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x102, None));
}

#[test]
/// Here the pool goes away as its thread ends. Without the notice, the server holds the
/// connection until its own idle deadline.
fn doh3_discarded_connection_notifies_the_server() {
    let (addr, trust, closes) = doh3_close_recorder(answer_in_kind);
    thread::spawn(move || {
        let request = q(1, "bye.test");
        let wire = request.try_encode().unwrap();
        exchange(
            addr,
            "dns.test",
            "/dns-query",
            &wire,
            &request,
            Duration::from_secs(5),
            &trust,
        )
        .expect("질의에 대한 답을 받지 못했습니다");
    })
    .join()
    .unwrap();
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("버려진 연결이 서버에 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x100, None));
}

#[test]
/// Later answers from such a server on the same connection cannot be trusted either.
fn doh3_mismatched_answer_closes_with_general_protocol_error() {
    let (addr, trust, closes) = doh3_close_recorder(answer_other_question);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("클라이언트가 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x101, None));
}

/// The connection goes into this thread's pool and is dropped with the thread.
fn exchange_once(addr: SocketAddr, trust: &Arc<TrustStore>) -> Result<Message, ForwardError> {
    let request = q(1, "page.test");
    let wire = request.try_encode().unwrap();
    exchange(
        addr,
        "dns.test",
        "/dns-query",
        &wire,
        &request,
        Duration::from_secs(5),
        trust,
    )
}

#[test]
/// A non-200 answer is a complete HTTP message on a healthy connection. Closing with
/// H3_MESSAGE_ERROR would tell the server its response was broken, and reconnecting would
/// repeat the handshake to get the same answer. Pages larger than the response buffer limit
/// behave the same.
fn doh3_error_page_fails_only_that_query() {
    for page in [HTML_PAGE.to_vec(), vec![b'x'; 200 * 1024]] {
        let size = page.len();
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        let (addr, trust, peers, closes) = doh3_close_recorder_with(move |h3c, sid, _| {
            counted.fetch_add(1, Ordering::Relaxed);
            answer_with_html_page(h3c, sid, b"404", &page);
        });
        let results =
            thread::spawn(move || [exchange_once(addr, &trust), exchange_once(addr, &trust)])
                .join()
                .unwrap();
        for result in results {
            assert_eq!(
                result.err(),
                Some(ForwardError::Io("DoH3 non-200 status: 404".into())),
                "페이지 {size} 바이트"
            );
        }
        assert_eq!(
            requests.load(Ordering::Relaxed),
            2,
            "오류 상태를 받은 질의를 다시 보냈습니다 (페이지 {size} 바이트)"
        );
        assert_eq!(
            peers.load(Ordering::Relaxed),
            1,
            "오류 상태를 받은 연결을 버렸습니다 (페이지 {size} 바이트)"
        );
        let close = closes
            .recv_timeout(Duration::from_secs(10))
            .expect("스레드가 끝나며 버린 연결이 서버에 종료를 알리지 않았습니다");
        assert_eq!(
            (close.error_code, close.frame_type),
            (0x100, None),
            "페이지 {size} 바이트"
        );
    }
}

#[test]
/// Under RFC 8484 a 200 carries a DNS message. A server breaking that is told
/// H3_GENERAL_PROTOCOL_ERROR, and the query fails as with a mismatched answer.
fn doh3_success_status_without_a_dns_message_is_a_bad_response() {
    let (addr, trust, _peers, closes) =
        doh3_close_recorder_with(|h3c, sid, _| answer_with_html_page(h3c, sid, b"200", HTML_PAGE));
    let result = thread::spawn(move || exchange_once(addr, &trust))
        .join()
        .unwrap();
    assert_eq!(result.err(), Some(ForwardError::BadResponse));
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("클라이언트가 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x101, None));
}

#[test]
fn doh3_forward_verified_and_reuses_connection() {
    let (addr, trust) = doh3_server(Ipv4Addr::new(4, 4, 4, 4));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    let r1 = fwd.resolve(&q(0xABCD, "secure.test")).unwrap();
    assert_eq!(r1.header.id, 0xABCD);
    assert_eq!(r1.answers.len(), 1);
    match &r1.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(4, 4, 4, 4)),
        o => panic!("A 기대, {o:?}"),
    }

    let r2 = fwd.resolve(&q(0x2222, "again.test")).unwrap();
    assert_eq!(r2.header.id, 0x2222);
    assert_eq!(r2.answers.len(), 1);
}

#[test]
fn doh3_idle_alive_connection_is_reused() {
    let (addr, trust, peers) = doh3_server_ex(Ipv4Addr::new(7, 7, 7, 7), false);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    fwd.resolve(&q(0x1, "a.test")).unwrap();
    assert_eq!(peers.load(Ordering::Relaxed), 1);
    std::thread::sleep(Duration::from_millis(120));
    let r = fwd.resolve(&q(0x2, "b.test")).unwrap();
    assert_eq!(r.answers.len(), 1);
    assert_eq!(peers.load(Ordering::Relaxed), 1, "유휴 후에도 재사용");
}

#[test]
fn doh3_reused_zombie_fails_fast_then_reconnects() {
    let (addr, trust, peers) = doh3_server_ex(Ipv4Addr::new(8, 8, 8, 8), true);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    fwd.resolve(&q(0x1, "first.test")).unwrap();
    assert_eq!(peers.load(Ordering::Relaxed), 1);

    let start = Instant::now();
    let r = fwd.resolve(&q(0x2, "second.test")).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(r.answers.len(), 1);
    assert_eq!(r.header.id, 0x2);
    assert_eq!(peers.load(Ordering::Relaxed), 2, "좀비 실패 후 새 연결");
    assert!(
        elapsed < Duration::from_secs(2),
        "5초 데드라인을 소진하지 않아야 함: {elapsed:?}"
    );
}

#[test]
/// A connection opened for the query that loses it shows the server failing: asking again
/// would only cost the server another connection and handshake.
fn doh3_query_lost_on_a_new_connection_is_not_asked_again() {
    let upstream = quic_upstream(b"h3", "dns.test", |query, _| {
        Act::Answer(answer_other_question(query))
    });
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(upstream.addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(upstream.trust);
    assert!(fwd.resolve(&q(0x1, "asked.test")).is_err());
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "새 연결이 잃은 질의를 다시 물었습니다"
    );
}

#[test]
/// The server processed nothing of the query, so a new connection may still answer it.
fn doh3_query_left_unprocessed_on_a_new_connection_is_asked_again() {
    let upstream = quic_upstream(b"h3", "dns.test", |query, arrival| {
        if arrival.connection == 1 {
            Act::Refuse
        } else {
            Act::Answer(answer_for(query, Ipv4Addr::new(8, 8, 4, 4)))
        }
    });
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(upstream.addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(upstream.trust);
    assert_eq!(fwd.resolve(&q(0x1, "again.test")).unwrap().header.id, 0x1);
    assert_eq!(upstream.connections.load(Ordering::Relaxed), 2);
}

#[test]
/// The server acknowledges the PINGs sent while it is slow, so the query waits for the answer
/// on the same connection.
fn doh3_slow_answer_arrives_on_the_same_connection() {
    let address = Ipv4Addr::new(9, 9, 9, 2);
    let upstream = slow_upstream(b"h3", address);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(upstream.addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(upstream.trust);
    let r = fwd.resolve(&q(0x1, "slow.test")).unwrap();
    assert_eq!(r.answers[0].rdata, RData::A(address));
    assert_eq!(
        upstream.connections.load(Ordering::Relaxed),
        1,
        "느리게 답하는 서버의 연결을 버렸습니다"
    );
}

#[test]
fn doh3_rejects_untrusted_cert() {
    let (addr, _trust) = doh3_server(Ipv4Addr::new(6, 6, 6, 6));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
}

#[test]
/// A stricter trust policy must not reuse QUIC connections or sessions from before.
fn doh3_cache_is_scoped_to_trust_policy() {
    let (addr, trust) = doh3_server(Ipv4Addr::new(6, 6, 6, 7));
    let trusted = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(3),
    )
    .with_trust(trust);
    trusted.resolve(&q(1, "trusted.test")).unwrap();

    let untrusted = Forwarder::with_upstreams(
        vec![Upstream::doh3(addr, "dns.test", "/dns-query")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(untrusted.resolve(&q(2, "must-reverify.test")).is_err());
}

#[test]
#[ignore = "네트워크 필요(Cloudflare DoH3 실서버 상호운용성 테스트)"]
fn doh3_live_cloudflare() {
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh3(
            "1.1.1.1:443".parse().unwrap(),
            "cloudflare-dns.com",
            "/dns-query",
        )],
        Duration::from_secs(8),
    );
    let resp = fwd
        .resolve(&q(0x4242, "example.com"))
        .expect("DoH3 질의 성공");
    assert!(resp.header.response);
    assert_eq!(resp.header.id, 0x4242);
    assert!(
        resp.answers.iter().any(|r| matches!(r.rdata, RData::A(_))),
        "A 레코드"
    );
}
