//! DNS over QUIC upstream (RFC 9250). Each query opens a new bidirectional stream, so unlike TCP
//! transports one stalled query does not hold up the others.

use std::cell::RefCell;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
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
use crate::ForwardError;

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
    trust: &Arc<TrustStore>,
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
    trust: &Arc<TrustStore>,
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
            let Some(n) = self.sock.try_recv(&mut buf)? else {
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
#[path = "../tests/unit/doq.rs"]
mod tests;
