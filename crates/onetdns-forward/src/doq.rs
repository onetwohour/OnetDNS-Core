//! DNS over QUIC upstream (RFC 9250). Each query opens a new bidirectional stream, so unlike TCP
//! transports one stalled query does not hold up the others.

use std::cell::RefCell;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use onetdns_proto::Message;
use onetdns_quic::{doq, Connection, DoqClient, DoqResponse};
use onetdns_tls::TrustStore;

use crate::quicdrive::{
    check_liveness, check_peer_revocation, feed, flush_out, handshake_failed, harvest_sessions,
    liveness_due_ms, new_client_connection, pump_handshake, read_answer, recv_once, QuicSocket,
    READS_PER_PUMP,
};
use crate::trust::TlsCacheScope;
use crate::{io_err, ForwardError};

/// One query at a time.
pub(crate) struct DoqConn {
    sock: QuicSocket,
    client: DoqClient,

    /// The zero of the connection's clock.
    created: Instant,
    server_name: String,
    /// Checked once per connection; from the start when the policy it was made under checks none.
    revocation_checked: bool,
}

impl Drop for DoqConn {
    /// Tells the server the connection is going away, whichever way it is dropped: error, timeout,
    /// silence, eviction, or thread exit. An open connection closes with no error code; a
    /// closed one sends only its queued close frame. The socket closes too, so there is no wait for
    /// the closing period. Without the notice, the server holds the connection until its own idle
    /// deadline.
    fn drop(&mut self) {
        if !self.client.conn().is_closed() {
            self.client.conn_mut().close(doq::NO_ERROR, "");
        }
        let _ = flush_out(&mut self.sock, &mut self.client);
    }
}

thread_local! {
    static POOL: RefCell<crate::connect::SourcedPool<(SocketAddr, String, TlsCacheScope), DoqConn>> =
        RefCell::new(crate::connect::SourcedPool::default());
}

/// A failed connection leaves the pool. The query is asked once more on a new one if the failed
/// one was kept from before, as [`Lost::asks_again`] has it; DoQ has no GOAWAY to leave a query
/// unprocessed.
///
/// [`Lost::asks_again`]: crate::Lost::asks_again
pub(crate) fn exchange(
    addr: SocketAddr,
    server_name: &str,
    wire: &[u8],
    request: &Message,
    timeout: Duration,
    trust: &TrustStore,
) -> Result<Message, ForwardError> {
    let deadline = crate::deadline::deadline_after(timeout);
    POOL.with(|pool| {
        pool.borrow_mut().retire_moved();
        let scope = crate::trust::tls_cache_scope(trust);
        let key = (addr, server_name.to_string(), scope);

        loop {
            let reused = { pool.borrow().contains_key(&key) };
            if !reused {
                let c = connect(addr, server_name, deadline, trust, scope)?;
                pool.borrow_mut().insert(key.clone(), c);
            }
            let res = {
                let mut p = pool.borrow_mut();
                let conn = p.get_mut(&key).expect("Just inserted");
                let r = roundtrip(conn, wire, request, deadline);
                if r.is_ok() {
                    harvest_sessions(conn.client.conn_mut(), addr, server_name, b"doq", scope);
                }
                r
            };
            let error = match res {
                Ok(resp) => return Ok(resp),
                Err(error) => error,
            };
            pool.borrow_mut().remove(&key);
            if !reused {
                return Err(error);
            }
            onetdns_core::debug!(event = "forward.conn_retry",
                transport = "doq",
                addr = %addr,
                reason = ?error,
                "Could not reuse the existing connection; retrying on a new one"
            );
        }
    })
}

fn connect(
    addr: SocketAddr,
    server_name: &str,
    deadline: Instant,
    trust: &TrustStore,
    scope: TlsCacheScope,
) -> Result<DoqConn, ForwardError> {
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ForwardError::Timeout)?;
    let created = Instant::now();
    let (sock, conn) = new_client_connection(
        addr,
        server_name,
        b"doq",
        doq::PEER_UNI_STREAMS,
        Some(timeout),
        trust,
        scope,
    )?;
    let checks_revocation = scope.checks_revocation();
    DoqConn::establish(
        sock,
        conn,
        created,
        server_name,
        checks_revocation,
        deadline,
    )
    .inspect_err(|error| {
        crate::note_upstream_connect_failure("doq", addr, server_name, error);
    })
}

impl DoqConn {
    pub(crate) fn take_new_session(&mut self) -> Option<onetdns_tls::TlsSession> {
        self.client.conn_mut().take_new_session()
    }

    /// `created` is when `conn` was made, its clock's zero. `checks_revocation` is whether the
    /// policy it was made under checks the server's certificate for revocation.
    pub(crate) fn new(
        sock: QuicSocket,
        conn: Connection,
        created: Instant,
        server_name: &str,
        checks_revocation: bool,
    ) -> Self {
        DoqConn {
            sock,
            client: DoqClient::new(conn),
            created,
            server_name: server_name.to_string(),
            revocation_checked: !checks_revocation,
        }
    }

    /// Completes the handshake. `created` is when `conn` was made, its clock's zero.
    fn establish(
        sock: QuicSocket,
        conn: Connection,
        created: Instant,
        server_name: &str,
        checks_revocation: bool,
        deadline: Instant,
    ) -> Result<Self, ForwardError> {
        let mut c = DoqConn::new(sock, conn, created, server_name, checks_revocation);
        if !c.client.conn().can_send_early() {
            pump_handshake(&mut c.sock, &mut c.client, created, deadline)?;
        }
        Ok(c)
    }

    pub(crate) fn socket(&self) -> &UdpSocket {
        self.sock.socket()
    }

    pub(crate) fn rtt(&self) -> Duration {
        Duration::from_millis(self.client.conn().srtt_ms())
    }

    fn now_ms(&self) -> u64 {
        self.created.elapsed().as_millis() as u64
    }

    /// When the connection's timers next need running, if any is set.
    pub(crate) fn next_timer(&self) -> Option<Instant> {
        let due = self.client.conn().next_timeout_ms()?;
        self.created.checked_add(Duration::from_millis(due))
    }

    /// When a query waiting on the connection next checks on the server.
    pub(crate) fn liveness_due(&self) -> Option<Instant> {
        let due = liveness_due_ms(self.client.conn())?;
        self.created.checked_add(Duration::from_millis(due))
    }

    /// True once a query can go out: the handshake is done, or the query can ride in early data.
    fn can_ask(&self) -> bool {
        let conn = self.client.conn();
        conn.can_send_early() || (conn.is_handshake_complete() && conn.can_send_app())
    }

    /// Reads what a non-blocking socket holds, runs the timers that are due, and sends what is
    /// queued.
    fn pump(&mut self) -> Result<(), ForwardError> {
        let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
        let now = self.now_ms();
        self.client.conn_mut().set_now(now);
        for _ in 0..READS_PER_PUMP {
            let Some(n) = self.sock.try_recv(&mut buf).map_err(io_err)? else {
                break;
            };
            feed(&mut self.client, &mut buf[..n])?;
        }
        let now = self.now_ms();
        let conn = self.client.conn_mut();
        if conn.next_timeout_ms().is_some_and(|due| now >= due) {
            conn.on_timeout(now);
        }
        flush_out(&mut self.sock, &mut self.client)
    }

    /// Returns the query's stream.
    fn send_query(&mut self, wire: &[u8]) -> Result<u64, ForwardError> {
        if wire.len() > 0xffff {
            return Err(ForwardError::BadResponse);
        }
        let now = self.now_ms();
        let conn = self.client.conn_mut();
        conn.set_now(now);
        conn.on_timeout(now);
        if conn.is_closed() {
            return Err(ForwardError::Io("Idle DoQ connection closed".into()));
        }
        check_peer_revocation(conn, &self.server_name, &mut self.revocation_checked)?;

        let sid = match self.client.send_query(wire) {
            Ok(sid) => sid,
            Err(error) => {
                self.client
                    .conn_mut()
                    .close(doq::INTERNAL_ERROR, "Could not send the DNS query");
                return Err(ForwardError::Io(format!(
                    "Could not send DoQ request: {error}"
                )));
            }
        };
        flush_out(&mut self.sock, &mut self.client)?;
        Ok(sid)
    }

    /// The answer on stream `sid`, once it has come or the stream has failed.
    fn answer(&mut self, sid: u64, request: &Message) -> Option<Result<Message, ForwardError>> {
        if let Err(error) = check_peer_revocation(
            self.client.conn_mut(),
            &self.server_name,
            &mut self.revocation_checked,
        ) {
            return Some(Err(error));
        }
        let response = loop {
            let (stream_id, response) = self.client.next_response()?;
            if stream_id == sid {
                break response;
            }
        };
        let DoqResponse::Dns(dns) = response else {
            return Some(Err(ForwardError::Io(
                "DoQ server reset the request stream".into(),
            )));
        };
        let resp = read_answer(&dns, request, 0);
        if resp.is_err() {
            self.client
                .conn_mut()
                .close(doq::PROTOCOL_ERROR, "Invalid DNS response");
        }
        Some(resp)
    }

    /// On a non-blocking socket, moves the handshake on and sends `wire` once it can go out. Some
    /// once sent.
    pub(crate) fn try_ask(&mut self, wire: &[u8]) -> Result<Option<Asked>, ForwardError> {
        if !self.can_ask() {
            self.pump()?;
            if self.client.conn().is_closed() {
                return Err(handshake_failed(self.client.conn()));
            }
            if !self.can_ask() {
                return Ok(None);
            }
        }
        let sid = self.send_query(wire)?;
        Ok(Some(Asked { sid }))
    }

    /// On a non-blocking socket, moves `asked` on. Some once it is over.
    pub(crate) fn poll_answer(
        &mut self,
        asked: &Asked,
        request: &Message,
    ) -> Option<Result<Message, ForwardError>> {
        if let Err(error) = self.pump() {
            return Some(Err(error));
        }
        if let Some(result) = self.answer(asked.sid, request) {
            return Some(result);
        }
        if self.client.conn().is_closed() {
            return Some(Err(closed_by_server()));
        }
        let now = self.now_ms();
        if !check_liveness(self.client.conn_mut(), now) {
            return Some(Err(silent()));
        }
        flush_out(&mut self.sock, &mut self.client).err().map(Err)
    }
}

/// A query sent over a non-blocking connection.
pub(crate) struct Asked {
    sid: u64,
}

fn closed_by_server() -> ForwardError {
    ForwardError::Io("DoQ server closed the connection".into())
}

fn silent() -> ForwardError {
    ForwardError::Io("No response on the DoQ connection; server marked unavailable".into())
}

/// Waits on a blocking socket.
fn roundtrip(
    c: &mut DoqConn,
    wire: &[u8],
    request: &Message,
    deadline: Instant,
) -> Result<Message, ForwardError> {
    let sid = c.send_query(wire)?;
    let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
    while Instant::now() < deadline {
        if c.client.conn().is_closed() {
            return Err(closed_by_server());
        }
        if !recv_once(&c.sock, &mut c.client, c.created, &mut buf)? {
            let now = c.now_ms();
            c.client.conn_mut().on_timeout(now);
        }
        let now = c.now_ms();
        if !check_liveness(c.client.conn_mut(), now) {
            return Err(silent());
        }
        flush_out(&mut c.sock, &mut c.client)?;
        if let Some(result) = c.answer(sid, request) {
            return result;
        }
    }
    Err(ForwardError::Timeout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::thread;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use onetdns_proto::{Name, RData, RecordType};

    use crate::forwarder::Forwarder;
    use crate::testing::answer_for;
    use crate::testing::quic::{quic_upstream, slow_upstream, Act};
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
        let mut conn = connect(addr, "dns.test", deadline, &trust, scope)
            .expect("업스트림에 연결하지 못했습니다");
        crate::quicdrive::cancel_first_query_stream(conn.client.conn_mut(), doq::REQUEST_CANCELLED);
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
}
