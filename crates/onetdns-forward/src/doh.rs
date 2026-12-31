use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_http2::{H2Client, H2Error};
use onetdns_tls::{ClientConfig, KeyExchangePolicy, TlsSession, TlsStream, TrustStore};

use crate::connect::{connect_tls, TlsFailure, TlsKey, UpstreamTcp};
use crate::trust::TlsCacheScope;
use crate::ForwardError;

pub(crate) struct DohConn {
    pub(crate) client: H2Client<TlsStream<UpstreamTcp>>,

    pub(crate) rtt_hint: Duration,
}

impl DohConn {
    pub(crate) fn rest(&mut self) {
        drop(self.client.stream_mut().take_session());
        self.client.stream_mut().rest();
        self.client.rest();
    }
}

pub(crate) enum ConnectError {
    Tcp(ForwardError),
    Tls(onetdns_tls::TlsError),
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
    static SESSIONS: RefCell<HashMap<TlsKey, TlsSession>> = RefCell::new(HashMap::new());
}

pub(crate) fn keep_session(key: &TlsKey, tls: &mut onetdns_tls::TlsConnection) {
    if let Some(session) = tls.take_session() {
        SESSIONS.with(|sessions| sessions.borrow_mut().insert(key.clone(), session));
    }
}

pub(crate) fn connect_h2(
    (addr, server_name): (SocketAddr, &str),
    deadline: Instant,
    trust: &Arc<TrustStore>,
    scope: TlsCacheScope,
) -> Result<DohConn, ConnectError> {
    let cfg = h2_config(server_name, trust, scope.key_exchange(), None);
    let (tcp, tls, rtt_hint) = connect_tls(addr, cfg, deadline)?;
    let client = H2Client::connect(TlsStream::new(tls, tcp)).map_err(|_| ConnectError::Preface)?;
    Ok(DohConn { client, rtt_hint })
}

/// Without a session, so the server cannot tell one fetch from another client's.
pub(crate) fn key_configs(
    (addr, server_name): (SocketAddr, &str),
    path: &str,
    trust: &Arc<TrustStore>,
    scope: TlsCacheScope,
    deadline: Instant,
) -> Result<Vec<u8>, ForwardError> {
    let mut conn =
        connect_h2((addr, server_name), deadline, trust, scope).map_err(|error| match error {
            ConnectError::Tcp(error) | ConnectError::Revoked(error) => error,
            ConnectError::Tls(error) => ForwardError::Io(format!("TLS handshake failed: {error}")),
            ConnectError::Preface => ForwardError::Io("HTTP/2 preface".into()),
        })?;
    let configs = conn.client.key_configs(server_name, path);
    configs.map_err(|error| match error {
        H2Error::BadStatus(status) => ForwardError::Io(format!("Key config status {status}")),
        H2Error::NoRoom => ForwardError::Busy,
        _ => ForwardError::Io("Could not fetch the key config".into()),
    })
}

pub(crate) fn client_config(key: &TlsKey, trust: &Arc<TrustStore>) -> ClientConfig {
    let (_, server_name, scope) = key;
    let session = SESSIONS.with(|sessions| sessions.borrow().get(key).cloned());
    h2_config(server_name, trust, scope.key_exchange(), session)
}

fn h2_config(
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

pub(crate) fn arm_probe(conn: &mut DohConn, deadline: Instant) {
    let probe_deadline = crate::deadline::kept_try_until(conn.rtt_hint, deadline);
    conn.client
        .stream_mut()
        .inner_mut()
        .set_deadline(probe_deadline);
}

#[cfg(test)]
#[path = "../tests/unit/doh.rs"]
mod tests;
