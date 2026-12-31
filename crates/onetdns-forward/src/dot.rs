use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::Message;
use onetdns_tls::{ClientConfig, TlsConnection, TlsSession, TrustStore};

use crate::connect::{connect_tls, Connected, TlsFailure, TlsKey, UpstreamTcp};
use crate::deadline::kept_try_until;
use crate::framing::framed;
use crate::trust::tls_cache_scope;
use crate::upstream::Endpoint;
use crate::{validate_response, ForwardError};

pub(crate) struct DotConn {
    tcp: UpstreamTcp,
    tls: TlsConnection,

    buf: Vec<u8>,

    rtt: Duration,
}

impl DotConn {
    pub(crate) fn new(tcp: UpstreamTcp, tls: TlsConnection, rtt: Duration) -> Self {
        Self {
            tcp,
            tls,
            buf: Vec::new(),
            rtt,
        }
    }

    pub(crate) fn kept_try_until(&self, deadline: Instant) -> Instant {
        kept_try_until(self.rtt, deadline)
    }
}

thread_local! {
    static POOL: RefCell<crate::connect::SourcedPool<TlsKey, DotConn>> =
        RefCell::new(crate::connect::SourcedPool::default());
    static SESSIONS: RefCell<HashMap<TlsKey, TlsSession>> = RefCell::new(HashMap::new());
}

pub(crate) fn keep_session(key: &TlsKey, tls: &mut TlsConnection) {
    if let Some(session) = tls.take_session() {
        SESSIONS.with(|sessions| sessions.borrow_mut().insert(key.clone(), session));
    }
}

pub(crate) fn exchange(
    endpoint: &Endpoint,
    server_name: &str,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
    trust: &Arc<TrustStore>,
) -> Result<Message, ForwardError> {
    let deadline = crate::deadline::deadline_after(timeout);
    POOL.with(|pool| {
        pool.borrow_mut().retire_moved();
        let key = (
            endpoint.clone(),
            server_name.to_string(),
            tls_cache_scope(trust),
        );

        loop {
            let reused = { pool.borrow().contains_key(&key) };
            if !reused {
                let (tcp, tls, rtt) = connect(&key, trust, deadline)?;
                pool.borrow_mut()
                    .insert(key.clone(), DotConn::new(tcp, tls, rtt));
            }
            let res = {
                let mut p = pool.borrow_mut();
                let conn = p.get_mut(&key).expect("Just inserted");
                let until = if reused {
                    conn.kept_try_until(deadline)
                } else {
                    deadline
                };
                let r = roundtrip(conn, wire, wire_id, request, until);
                keep_session(&key, &mut conn.tls);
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
                transport = "dot",
                addr = %endpoint,
                reason = ?error,
                "Could not reuse the existing connection; retrying on a new one"
            );
        }
    })
}

pub(crate) fn client_config(key: &TlsKey, trust: &Arc<TrustStore>) -> ClientConfig {
    let (_, server_name, scope) = key;
    ClientConfig {
        server_name: server_name.clone(),
        verify_name: true,
        roots: Some(trust.clone()),
        alpn: vec![b"dot".to_vec()],
        session: SESSIONS.with(|sessions| sessions.borrow().get(key).cloned()),
        key_exchange: scope.key_exchange(),
        ..Default::default()
    }
}

fn connect(
    key: &TlsKey,
    trust: &Arc<TrustStore>,
    deadline: Instant,
) -> Result<Connected, ForwardError> {
    let (endpoint, server_name, _) = key;
    connect_tls(endpoint, client_config(key, trust), deadline).map_err(|failure| match failure {
        TlsFailure::Handshake(e) => {
            crate::note_upstream_connect_failure("dot", endpoint, server_name, &e);
            ForwardError::Io(format!("DoT handshake failed: {e}"))
        }
        TlsFailure::Tcp(e) | TlsFailure::Revoked(e) => e,
    })
}

pub(crate) fn roundtrip(
    conn: &mut DotConn,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    deadline: Instant,
) -> Result<Message, ForwardError> {
    let framed = framed(wire)?;
    conn.tcp.set_deadline(deadline);
    conn.tls.write_app(&mut conn.tcp, &framed).map_err(tls_io)?;

    let lenb = read_n(conn, 2, deadline)?;
    let rlen = u16::from_be_bytes([lenb[0], lenb[1]]) as usize;
    let rbuf = read_n(conn, rlen, deadline)?;
    let resp = Message::parse(&rbuf).map_err(|_| ForwardError::BadResponse)?;
    validate_response(request, &resp, Some(wire_id))?;
    Ok(resp)
}

fn read_n(conn: &mut DotConn, n: usize, deadline: Instant) -> Result<Vec<u8>, ForwardError> {
    while conn.buf.len() < n {
        conn.tcp.set_deadline(deadline);
        let chunk = conn.tls.read_app(&mut conn.tcp).map_err(tls_io)?;
        if chunk.is_empty() {
            return Err(ForwardError::Io("DoT server closed the connection".into()));
        }
        conn.buf.extend_from_slice(&chunk);
    }
    let out = conn.buf[..n].to_vec();
    conn.buf.drain(..n);
    Ok(out)
}

/// Which check failed would be an oracle for the peer.
fn tls_io(_e: onetdns_tls::TlsError) -> ForwardError {
    ForwardError::Io("I/O error on the DoT TLS connection".into())
}

#[cfg(test)]
#[path = "../tests/unit/dot.rs"]
mod tests;
