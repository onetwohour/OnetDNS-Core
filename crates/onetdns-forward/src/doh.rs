//! DNS over HTTPS upstream on HTTP/2 (RFC 8484).

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_http2::{H2Client, H2Error};
use onetdns_proto::Message;
use onetdns_tls::{ClientConfig, KeyExchangePolicy, TlsSession, TlsStream, TrustStore};

use crate::connect::{connect_tls, TlsFailure, TlsKey, UpstreamTcp};
use crate::trust::RevocationCheck;
use crate::upstream::Endpoint;
use crate::{age_answer, validate_response, ForwardError, Lost};

pub(crate) struct DohConn {
    pub(crate) client: H2Client<TlsStream<UpstreamTcp>>,

    /// Observed round-trip time; sets the PING wait on reuse.
    pub(crate) rtt_hint: Duration,
}

/// The status `peer` answered a request with, why this side gave up that request alone, or the
/// request lost with the connection.
pub(crate) fn status_or_lost(
    peer: &str,
    error: H2Error,
) -> Result<Result<u16, ForwardError>, Lost> {
    let error = match error {
        H2Error::BadStatus(status) => return Ok(Ok(status)),
        H2Error::NoRoom => return Ok(Err(ForwardError::Busy)),
        H2Error::Refused => {
            let error = ForwardError::Io(format!("{peer} left the request unprocessed"));
            return Err(Lost::unprocessed(error));
        }
        H2Error::Closed => ForwardError::Io(format!("{peer} closed the connection")),
        H2Error::Protocol => ForwardError::BadResponse,
        H2Error::Io => ForwardError::Io(format!("I/O error on the {peer} connection")),
    };
    Err(error.into())
}

/// Where opening an HTTP/2 connection over TLS failed.
pub(crate) enum ConnectError {
    Tcp(ForwardError),
    Tls(onetdns_tls::TlsError),
    /// The revocation check refused the certificate.
    Revoked(ForwardError),
    Preface,
}

impl From<TlsFailure> for ConnectError {
    fn from(failure: TlsFailure) -> Self {
        match failure {
            TlsFailure::Tcp(error) => ConnectError::Tcp(error),
            TlsFailure::Handshake(error) => ConnectError::Tls(error),
            TlsFailure::Revoked(error) => ConnectError::Revoked(error),
        }
    }
}

thread_local! {
    static POOL: RefCell<crate::connect::SourcedPool<(Endpoint, String, String, crate::trust::TlsCacheScope), DohConn>> =
        RefCell::new(crate::connect::SourcedPool::default());
    /// Sessions for resuming dropped HTTP/2 connections quickly.
    static SESSIONS: RefCell<HashMap<TlsKey, TlsSession>> = RefCell::new(HashMap::new());
}

/// The session this thread kept for resuming a connection to `key`.
pub(crate) fn kept_session(key: &TlsKey) -> Option<TlsSession> {
    SESSIONS.with(|sessions| sessions.borrow().get(key).cloned())
}

fn keep(key: &TlsKey, session: TlsSession) {
    SESSIONS.with(|sessions| sessions.borrow_mut().insert(key.clone(), session));
}

/// Keeps the newest session `tls` received, for this thread's next connection to `key`.
#[cfg(unix)]
pub(crate) fn keep_session(key: &TlsKey, tls: &mut onetdns_tls::TlsConnection) {
    if let Some(session) = tls.take_session() {
        keep(key, session);
    }
}

/// Sends a PING ahead of the query, giving a two-stage deadline: a dead connection is given up
/// quickly, a live one gets the upstream's resolution time. A failed connection is dropped, and
/// the query asked again as [`with_pooled`] does. An error status from the server leaves the
/// connection in place and is not retried: it is the server's answer, a new connection would not
/// change it, and 429 and 503 also ask clients not to retry at once.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange(
    endpoint: &Endpoint,
    server_name: &str,
    path: &str,
    wire: &[u8],
    request: &Message,
    timeout: Duration,
    trust: &Arc<TrustStore>,
) -> Result<Message, ForwardError> {
    let deadline = crate::deadline::deadline_after(timeout);
    with_pooled(endpoint, server_name, path, deadline, trust, |conn| {
        roundtrip(conn, server_name, path, wire, request, deadline)
    })?
}

/// Runs `roundtrip` on this thread's connection for `endpoint`, `server_name` and `path`. A
/// request `roundtrip` lost takes the connection out of the pool, and is asked once more on a new
/// connection if [`Lost::asks_again`].
pub(crate) fn with_pooled<T>(
    endpoint: &Endpoint,
    server_name: &str,
    path: &str,
    deadline: Instant,
    trust: &Arc<TrustStore>,
    mut roundtrip: impl FnMut(&mut DohConn) -> Result<T, Lost>,
) -> Result<T, ForwardError> {
    POOL.with(|pool| {
        pool.borrow_mut().retire_moved();
        let scope = crate::trust::tls_cache_scope(trust);
        let key = (
            endpoint.clone(),
            server_name.to_string(),
            path.to_string(),
            scope,
        );
        let session_key = (endpoint.clone(), server_name.to_string(), scope);

        let mut retried = false;
        loop {
            let reused = { pool.borrow().contains_key(&key) };
            if !reused {
                let c = connect_h2(
                    endpoint,
                    server_name,
                    deadline,
                    trust,
                    scope.key_exchange(),
                    kept_session(&session_key),
                )
                .map_err(|error| forward_error(endpoint, server_name, error))?;
                pool.borrow_mut().insert(key.clone(), c);
            }
            let (res, session) = {
                let mut p = pool.borrow_mut();
                let conn = p.get_mut(&key).expect("Just inserted");
                let result = roundtrip(conn);
                let session = conn.client.stream_mut().take_session();
                (result, session)
            };
            if let Some(session) = session {
                keep(&session_key, session);
            }
            let lost = match res {
                Ok(answer) => return Ok(answer),
                Err(lost) => lost,
            };
            pool.borrow_mut().remove(&key);
            if retried || !lost.asks_again(reused) {
                return Err(lost.error);
            }
            retried = true;
            onetdns_core::debug!(event = "forward.conn_retry",
                transport = "doh",
                addr = %endpoint,
                path = path,
                reason = ?lost.error,
                "Could not reuse the existing connection; retrying on a new one"
            );
        }
    })
}

/// `error` as a query reports it. A failed handshake is logged too.
fn forward_error(endpoint: &Endpoint, server_name: &str, error: ConnectError) -> ForwardError {
    match error {
        ConnectError::Tcp(e) | ConnectError::Revoked(e) => e,
        ConnectError::Tls(e) => {
            crate::note_upstream_connect_failure("doh", endpoint, server_name, &e);
            ForwardError::Io(format!("DoH handshake: {e}"))
        }
        ConnectError::Preface => ForwardError::Io("DoH HTTP/2 preface".into()),
    }
}

/// Connects and starts HTTP/2, with the revocation check in force run as [`connect_tls`] runs it.
pub(crate) fn connect_h2(
    endpoint: &Endpoint,
    server_name: &str,
    deadline: Instant,
    trust: &Arc<TrustStore>,
    key_exchange: KeyExchangePolicy,
    session: Option<TlsSession>,
) -> Result<DohConn, ConnectError> {
    let cfg = client_config(server_name, trust, key_exchange, session);
    let (tcp, tls, rtt_hint) = connect_tls(endpoint, cfg, &RevocationCheck::current(), deadline)?;
    let client = H2Client::connect(TlsStream::new(tls, tcp)).map_err(|_| ConnectError::Preface)?;
    Ok(DohConn { client, rtt_hint })
}

/// Connects to the DoH server `key` names as [`connect_tls`] does, for a caller that runs HTTP/2
/// itself.
#[cfg(unix)]
pub(crate) fn connect(
    key: &TlsKey,
    trust: &Arc<TrustStore>,
    revocation: &RevocationCheck,
    session: Option<TlsSession>,
    deadline: Instant,
) -> Result<crate::connect::Connected, ForwardError> {
    let (endpoint, server_name, scope) = key;
    let cfg = client_config(server_name, trust, scope.key_exchange(), session);
    connect_tls(endpoint, cfg, revocation, deadline)
        .map_err(|failure| forward_error(endpoint, server_name, failure.into()))
}

fn client_config(
    server_name: &str,
    trust: &Arc<TrustStore>,
    key_exchange: KeyExchangePolicy,
    session: Option<TlsSession>,
) -> ClientConfig {
    ClientConfig {
        server_name: server_name.to_string(),
        verify_name: true,
        roots: Some(trust.clone()),
        alpn: vec![b"h2".to_vec()],
        session,
        key_exchange,
        ..Default::default()
    }
}

/// Sets the short deadline a probed request starts with; its `on_alive` moves it out to `deadline`.
/// A live server acknowledges the PING sent with the request at once.
pub(crate) fn arm_probe(conn: &mut DohConn, deadline: Instant) {
    let probe_deadline = crate::deadline::kept_try_until(conn.rtt_hint, deadline);
    conn.client
        .stream_mut()
        .inner_mut()
        .set_deadline(probe_deadline);
}

/// An outer Err means the connection is unusable. An inner Err means this query alone failed and
/// the connection is still good.
fn roundtrip(
    conn: &mut DohConn,
    server_name: &str,
    path: &str,
    wire: &[u8],
    request: &Message,
    deadline: Instant,
) -> Result<Result<Message, ForwardError>, Lost> {
    if wire.len() > 0xffff {
        return Err(ForwardError::BadResponse.into());
    }

    arm_probe(conn, deadline);
    let answer = conn.client.query_probed(server_name, path, wire, |stream| {
        stream.inner_mut().set_deadline(deadline);
    });
    let (body, age) = match answer {
        Ok(answer) => answer,
        Err(error) => {
            return Ok(Err(match status_or_lost("DoH server", error)? {
                Ok(status) => ForwardError::Io(format!("DoH non-200 status: {status}")),
                Err(error) => error,
            }));
        }
    };
    let mut resp = Message::parse(&body).map_err(|_| ForwardError::BadResponse)?;

    validate_response(request, &resp, Some(0))?;
    age_answer(&mut resp, age);
    Ok(Ok(resp))
}

#[cfg(test)]
#[path = "../tests/unit/doh.rs"]
mod tests;
