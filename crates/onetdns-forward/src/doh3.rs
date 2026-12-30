//! DNS over HTTP/3 upstream.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::Message;
use onetdns_quic::{H3Client, H3Error, H3Response};
use onetdns_tls::TrustStore;

use crate::quicdrive::{
    check_liveness, check_peer_revocation, flush_out, harvest_sessions, new_client_connection,
    pump_handshake, read_answer, recv_once, QuicSocket,
};
use crate::trust::TlsCacheScope;
use crate::{ForwardError, Lost};

/// One query at a time.
struct Doh3Conn {
    sock: QuicSocket,
    h3: H3Client,

    /// The zero of the connection's clock.
    created: Instant,
    server_name: String,
    /// Checked once per connection; from the start when the policy it was made under checks none.
    revocation_checked: bool,
}

impl Drop for Doh3Conn {
    /// Tells the server the connection is going away, whichever way it is dropped: error, timeout,
    /// silence, eviction, or thread exit. An open connection closes with no error code; a
    /// closed one sends only its queued close frame. The socket closes too, so there is no wait for
    /// the closing period. Without the notice, the server holds the connection until its own idle
    /// deadline.
    fn drop(&mut self) {
        if !self.h3.is_closed() {
            self.h3.close(H3Error::NoError);
        }
        let _ = flush_out(&mut self.sock, &mut self.h3);
    }
}

thread_local! {
    /// Keyed by address, server name, path, and security policy.
    static POOL: RefCell<crate::connect::SourcedPool<(SocketAddr, String, String, TlsCacheScope), Doh3Conn>> =
        RefCell::new(crate::connect::SourcedPool::default());
}

/// A failed connection leaves the pool, and the query is asked once more on a new one if
/// [`Lost::asks_again`]. An error status from the server leaves the connection in place and is not
/// retried: it is the server's answer, a new connection would not change it, and 429 and 503 also
/// ask clients not to retry at once.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange(
    addr: SocketAddr,
    server_name: &str,
    path: &str,
    wire: &[u8],
    request: &Message,
    timeout: Duration,
    trust: &Arc<TrustStore>,
) -> Result<Message, ForwardError> {
    let deadline = crate::deadline::deadline_after(timeout);
    POOL.with(|pool| {
        pool.borrow_mut().retire_moved();
        let scope = crate::trust::tls_cache_scope(trust);
        let key = (addr, server_name.to_string(), path.to_string(), scope);

        let mut retried = false;
        loop {
            let reused = { pool.borrow().contains_key(&key) };
            if !reused {
                let c = connect(addr, server_name, deadline, trust, scope)?;
                pool.borrow_mut().insert(key.clone(), c);
            }
            let res = {
                let mut p = pool.borrow_mut();
                let conn = p.get_mut(&key).expect("Just inserted");
                let r = roundtrip(conn, server_name, path, wire, request, deadline);
                if r.is_ok() {
                    harvest_sessions(conn.h3.conn_mut(), addr, server_name, b"h3", scope);
                }
                r
            };
            let lost = match res {
                Ok(answer) => return answer,
                Err(lost) => lost,
            };
            pool.borrow_mut().remove(&key);
            if retried || !lost.asks_again(reused) {
                return Err(lost.error);
            }
            retried = true;
            onetdns_core::debug!(event = "forward.conn_retry",
                transport = "doh3",
                addr = %addr,
                path = path,
                reason = ?lost.error,
                "Could not reuse the existing connection; retrying on a new one"
            );
        }
    })
}

/// Includes setting up the HTTP/3 control streams.
fn connect(
    addr: SocketAddr,
    server_name: &str,
    deadline: Instant,
    trust: &Arc<TrustStore>,
    scope: TlsCacheScope,
) -> Result<Doh3Conn, ForwardError> {
    let timeout = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ForwardError::Timeout)?;
    let created = Instant::now();
    let (sock, conn) = new_client_connection(
        addr,
        server_name,
        b"h3",
        onetdns_quic::h3::PEER_UNI_STREAMS,
        Some(timeout),
        trust,
        scope,
    )?;
    let mut c = Doh3Conn {
        sock,
        h3: H3Client::new(conn),
        created,
        server_name: server_name.to_string(),
        revocation_checked: !scope.checks_revocation(),
    };
    if !c.h3.can_send_early() {
        pump_handshake(&mut c.sock, &mut c.h3, created, deadline).inspect_err(|error| {
            crate::note_upstream_connect_failure("doh3", addr, server_name, error);
        })?;
    }
    Ok(c)
}

/// An outer Err means the connection is unusable. An inner Err means the server answered this query
/// alone with an error status, and the connection is still good.
fn roundtrip(
    c: &mut Doh3Conn,
    authority: &str,
    path: &str,
    wire: &[u8],
    request: &Message,
    deadline: Instant,
) -> Result<Result<Message, ForwardError>, Lost> {
    if wire.len() > 0xffff {
        return Err(ForwardError::BadResponse.into());
    }

    c.h3.set_now(c.created.elapsed().as_millis() as u64);
    c.h3.on_timeout(c.created.elapsed().as_millis() as u64);
    if c.h3.is_closed() {
        return Err(ForwardError::Io("DoH3 connection closed after idle".into()).into());
    }
    // A connection that got GOAWAY cannot open new requests. Returning here drops it from the pool
    // with H3_NO_ERROR and retries the query on a new connection; going through the send-failure
    // path would report the server's graceful close as our internal failure.
    if c.h3.is_going_away() {
        let error = ForwardError::Io("DoH3 server sent GOAWAY".into());
        return Err(Lost::unprocessed(error));
    }

    check_peer_revocation(c.h3.conn_mut(), &c.server_name, &mut c.revocation_checked)?;

    c.h3.set_now(c.created.elapsed().as_millis() as u64);
    let sid = match c.h3.send_request(authority, path, wire) {
        Ok(sid) => sid,
        Err(error) => {
            c.h3.close(H3Error::Internal);
            return Err(ForwardError::Io(format!("DoH3 request send: {error}")).into());
        }
    };
    flush_out(&mut c.sock, &mut c.h3)?;

    let mut buf = [0u8; onetdns_quic::MAX_RECV_UDP_PAYLOAD as usize];
    while Instant::now() < deadline {
        if c.h3.is_closed() {
            return Err(ForwardError::Io("DoH3 connection closed".into()).into());
        }
        if !recv_once(&c.sock, &mut c.h3, c.created, &mut buf)? {
            c.h3.on_timeout(c.created.elapsed().as_millis() as u64);
        }
        if !check_liveness(c.h3.conn_mut(), c.created.elapsed().as_millis() as u64) {
            let error =
                ForwardError::Io("DoH3 transport unresponsive; path considered dead".into());
            return Err(error.into());
        }
        flush_out(&mut c.sock, &mut c.h3)?;

        check_peer_revocation(c.h3.conn_mut(), &c.server_name, &mut c.revocation_checked)?;
        while let Some((rid, response)) = c.h3.next_response() {
            if rid != sid {
                continue;
            }
            // Under RFC 8484 a 200 response carries a DNS message. A 200 without one is a protocol
            // violation like an unparsable DNS body and closes the connection; other statuses fail
            // only this query.
            let resp = match response {
                H3Response::Dns { body, age } => read_answer(&body, request, age),
                H3Response::NotDns(200) => Err(ForwardError::BadResponse),
                H3Response::NotDns(status) => {
                    return Ok(Err(ForwardError::Io(format!(
                        "DoH3 non-200 status: {status}"
                    ))))
                }
                H3Response::Unprocessed => {
                    let error = ForwardError::Io("DoH3 server left the request unprocessed".into());
                    return Err(Lost::unprocessed(error));
                }
                H3Response::Reset => {
                    let error = ForwardError::Io("DoH3 server reset the request stream".into());
                    return Err(error.into());
                }
                H3Response::NoRoom => return Ok(Err(ForwardError::Busy)),
            };
            if resp.is_err() {
                c.h3.close(H3Error::GeneralProtocol);
            }
            return Ok(Ok(resp?));
        }
    }
    Err(ForwardError::Timeout.into())
}

#[cfg(test)]
#[path = "../tests/unit/doh3.rs"]
mod tests;
