use super::*;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::thread;

use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_proto::{Name, RData, RecordType};

use crate::forwarder::Forwarder;
use crate::testing::answer_for;
use crate::testing::quic::{cancel_first_query_stream, quic_upstream, slow_upstream, Act};
use crate::upstream::Upstream;

fn doq_server(ip: Ipv4Addr) -> (SocketAddr, Arc<TrustStore>) {
    let (addr, trust, _peers) = doq_server_ex(ip, false, "dns.test");
    (addr, trust)
}

/// Answers with `ip`; with `one_shot`, once per connection and then nothing more. Also returns
/// the number of connections made.
fn doq_server_ex(
    ip: Ipv4Addr,
    one_shot: bool,
    name: &str,
) -> (SocketAddr, Arc<TrustStore>, Arc<AtomicUsize>) {
    let upstream = quic_upstream(b"doq", name, move |query, _| {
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

#[test]
fn doq_forward_verified_and_reuses_connection() {
    let (addr, trust) = doq_server(Ipv4Addr::new(3, 3, 3, 3));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    let r1 = fwd.resolve(&q(0xABCD, "secure.test")).unwrap();
    assert_eq!(r1.header.id, 0xABCD);
    assert_eq!(r1.answers.len(), 1);
    match &r1.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(3, 3, 3, 3)),
        o => panic!("A 기대, {o:?}"),
    }

    let r2 = fwd.resolve(&q(0x1111, "again.test")).unwrap();
    assert_eq!(r2.header.id, 0x1111);
    assert_eq!(r2.answers.len(), 1);
}

#[test]
fn doq_idle_alive_connection_is_reused() {
    let (addr, trust, peers) = doq_server_ex(Ipv4Addr::new(7, 7, 7, 7), false, "dns.test");
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    fwd.resolve(&q(0x1, "a.test")).unwrap();
    assert_eq!(peers.load(Ordering::Relaxed), 1, "첫 질의는 새 연결 1개");
    std::thread::sleep(Duration::from_millis(120));
    let r = fwd.resolve(&q(0x2, "b.test")).unwrap();
    assert_eq!(r.answers.len(), 1);
    assert_eq!(peers.load(Ordering::Relaxed), 1, "유휴 후에도 재사용");
}

#[test]
fn doq_reused_zombie_fails_fast_then_reconnects() {
    let (addr, trust, peers) = doq_server_ex(Ipv4Addr::new(8, 8, 8, 8), true, "dns.test");
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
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
fn doq_query_lost_on_a_new_connection_is_not_asked_again() {
    let upstream = quic_upstream(b"doq", "dns.test", |query, _| {
        Act::Answer(answer_other_question(query))
    });
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(upstream.addr, "dns.test")],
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
/// The server acknowledges the PINGs sent while it is slow, so the query waits for the answer
/// on the same connection.
fn doq_slow_answer_arrives_on_the_same_connection() {
    let address = Ipv4Addr::new(9, 9, 9, 1);
    let upstream = slow_upstream(b"doq", address);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(upstream.addr, "dns.test")],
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
/// The server acknowledges the query and goes away. With nothing left in flight, only a PING
/// it never acknowledges shows it gone before the deadline.
fn doq_server_gone_after_acknowledging_fails_fast() {
    let upstream = quic_upstream(b"doq", "dns.test", |_, _| Act::Vanish);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(upstream.addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(upstream.trust);
    let start = Instant::now();
    let result = fwd.resolve(&q(0x1, "gone.test"));
    let elapsed = start.elapsed();
    assert!(result.is_err(), "{result:?}");
    assert!(
        elapsed < Duration::from_secs(3),
        "사라진 서버를 데드라인까지 기다렸습니다: {elapsed:?}"
    );
}

#[test]
fn doq_many_sequential_reuses_all_succeed() {
    let (addr, trust) = doq_server(Ipv4Addr::new(2, 2, 2, 2));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    for i in 0..8u16 {
        let r = fwd.resolve(&q(0x100 + i, "loop.test")).unwrap();
        assert_eq!(r.header.id, 0x100 + i);
        assert_eq!(r.answers.len(), 1);
    }
}

#[test]
fn doq_enforces_revocation_hook() {
    let (addr, trust, _) = doq_server_ex(Ipv4Addr::new(4, 4, 4, 4), false, "revoke.test");
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "revoke.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    fwd.resolve(&q(0x8, "before-policy-change.test")).unwrap();

    crate::trust::set_revocation_hook(Box::new(|chain, host| {
        if host == "revoke.test" && !chain.is_empty() {
            Err("폐기됨".to_string())
        } else {
            Ok(())
        }
    }));
    let res = fwd.resolve(&q(0x9, "x.test"));
    crate::trust::clear_revocation_hook();
    assert!(
        res.is_err(),
        "폐기 정책이 바뀌면 이전 QUIC 연결·세션을 버리고 새 훅을 적용해야"
    );
}

#[test]
fn doq_rejects_untrusted_cert() {
    let (addr, _trust) = doq_server(Ipv4Addr::new(5, 5, 5, 5));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
}

#[test]
/// Without the notice, the server holds the half-done connection until its own idle deadline.
fn doq_rejected_certificate_is_reported_to_the_server() {
    let (addr, _trust, closes) = doq_close_recorder("dns.test", answer_in_kind);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("클라이언트가 거부 사유를 서버에 보내지 않았습니다");
    assert_eq!(
        close.error_code,
        0x100 + 48,
        "unknown_ca 경고를 담은 CRYPTO_ERROR 여야 합니다"
    );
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
fn doq_close_recorder(
    name: &str,
    answer: fn(&Message) -> Message,
) -> (
    SocketAddr,
    Arc<TrustStore>,
    std::sync::mpsc::Receiver<onetdns_quic::PeerClose>,
) {
    let upstream = quic_upstream(b"doq", name, move |query, _| Act::Answer(answer(query)));
    (upstream.addr, upstream.trust, upstream.closes)
}

#[test]
/// Here the pool goes away as its thread ends. Without the notice, the server holds the
/// connection until its own idle deadline.
fn doq_discarded_connection_notifies_the_server() {
    let (addr, trust, closes) = doq_close_recorder("dns.test", answer_in_kind);
    thread::spawn(move || {
        let request = q(1, "bye.test");
        let wire = request.try_encode().unwrap();
        exchange(
            addr,
            "dns.test",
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
    assert_eq!((close.error_code, close.frame_type), (0x0, None));
}

#[test]
/// Later answers from such a server on the same connection cannot be trusted either.
fn doq_mismatched_answer_closes_with_protocol_error() {
    let (addr, trust, closes) = doq_close_recorder("dns.test", answer_other_question);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("클라이언트가 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x2, None));
}

#[test]
/// The query's stream has been cancelled, so the query cannot go on it. The connection is
/// dropped and the server is told of an internal failure, distinct from a normal close.
fn doq_unsendable_query_closes_with_internal_error() {
    let (addr, trust, closes) = doq_close_recorder("dns.test", answer_in_kind);
    let deadline = Instant::now() + Duration::from_secs(5);
    let scope = crate::trust::tls_cache_scope(&trust);
    let mut conn =
        connect(addr, "dns.test", deadline, &trust, scope).expect("업스트림에 연결하지 못했습니다");
    cancel_first_query_stream(conn.client.conn_mut(), doq::REQUEST_CANCELLED);
    let request = q(1, "stuck.test");
    let wire = request.try_encode().unwrap();
    let result = roundtrip(&mut conn, &wire, &request, deadline);
    assert!(matches!(result, Err(ForwardError::Io(_))), "{result:?}");
    drop(conn);
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("클라이언트가 종료를 알리지 않았습니다");
    assert_eq!((close.error_code, close.frame_type), (0x1, None));
}

#[test]
/// Goes out as a transport close carrying CRYPTO_ERROR, as when TLS rejects a certificate.
fn doq_revocation_rejection_is_reported_to_the_server() {
    let (addr, trust, closes) = doq_close_recorder("revoked.test", answer_in_kind);
    crate::trust::set_revocation_hook(Box::new(|_, host| {
        if host == "revoked.test" {
            Err("폐기됨".to_string())
        } else {
            Ok(())
        }
    }));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "revoked.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    let res = fwd.resolve(&q(1, "x.test"));
    crate::trust::clear_revocation_hook();
    assert!(
        res.is_err(),
        "폐기 확인이 거부한 서버의 답을 받아들였습니다"
    );
    let close = closes
        .recv_timeout(Duration::from_secs(10))
        .expect("클라이언트가 거부 사유를 서버에 보내지 않았습니다");
    assert_eq!(
        close.error_code,
        0x100 + 46,
        "certificate_unknown 경고를 담은 CRYPTO_ERROR 여야 합니다"
    );
    assert!(close.frame_type.is_some(), "전송 계층 종료여야 합니다");
}

#[test]
/// A stricter trust policy must not reuse QUIC connections or sessions from before.
fn doq_cache_is_scoped_to_trust_policy() {
    let (addr, trust) = doq_server(Ipv4Addr::new(5, 5, 5, 6));
    let trusted = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(3),
    )
    .with_trust(trust);
    trusted.resolve(&q(1, "trusted.test")).unwrap();

    let untrusted = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(untrusted.resolve(&q(2, "must-reverify.test")).is_err());
}

#[test]
#[ignore = "네트워크 필요(AdGuard DoQ 실서버 상호운용성 테스트)"]
fn doq_live_adguard() {
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(
            "94.140.14.14:853".parse().unwrap(),
            "dns.adguard-dns.com",
        )],
        Duration::from_secs(8),
    );
    let resp = fwd
        .resolve(&q(0x4242, "example.com"))
        .expect("DoQ 질의 성공");
    assert!(resp.header.response);
    assert_eq!(resp.header.id, 0x4242);
    assert!(
        resp.answers.iter().any(|r| matches!(r.rdata, RData::A(_))),
        "A 레코드"
    );
}

#[test]
fn doq_resumes_with_cached_session_and_zero_rtt() {
    let (addr, trust) = doq_server(Ipv4Addr::new(9, 9, 9, 9));

    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doq(addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust.clone());
    let r1 = fwd.resolve(&q(0x1001, "first.test")).unwrap();
    assert_eq!(r1.answers.len(), 1);
    assert!(
        crate::quicdrive::cached_session(
            addr,
            "dns.test",
            b"doq",
            crate::trust::tls_cache_scope(&trust)
        )
        .is_some(),
        "첫 연결에서 세션 티켓이 캐시되어야"
    );

    let trust2 = trust.clone();
    let handle = thread::spawn(move || {
        let fwd2 = Forwarder::with_upstreams(
            vec![Upstream::doq(addr, "dns.test")],
            Duration::from_secs(5),
        )
        .with_trust(trust2);
        fwd2.resolve(&q(0x1002, "resumed.test"))
            .expect("재개 연결 질의 성공")
    });
    let r2 = handle.join().unwrap();
    assert_eq!(r2.header.id, 0x1002);
    assert_eq!(r2.answers.len(), 1);
    match &r2.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(9, 9, 9, 9)),
        o => panic!("A 기대, {o:?}"),
    }
}
