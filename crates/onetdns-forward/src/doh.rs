use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use onetdns_http2::{H2Client, H2Error};
use onetdns_tls::{
    client_handshake, ClientConfig, KeyExchangePolicy, TlsSession, TlsStream, TrustStore,
};

use crate::connect::{connect_upstream, TlsKey};
use crate::trust::{RevocationCheck, TlsCacheScope};
use crate::ForwardError;

thread_local! {
    static SESSIONS: RefCell<HashMap<TlsKey, TlsSession>> = RefCell::new(HashMap::new());
}

pub(crate) fn keep_session(key: &TlsKey, tls: &mut onetdns_tls::TlsConnection) {
    if let Some(session) = tls.take_session() {
        SESSIONS.with(|sessions| sessions.borrow_mut().insert(key.clone(), session));
    }
}

/// Without a session, so the server cannot tell one fetch from another client's.
pub(crate) fn key_configs(
    (addr, server_name): (SocketAddr, &str),
    path: &str,
    trust: &Arc<TrustStore>,
    scope: TlsCacheScope,
    deadline: Instant,
) -> Result<Vec<u8>, ForwardError> {
    let cfg = h2_config(server_name, trust, scope.key_exchange(), None);
    let mut tcp = connect_upstream(addr, deadline)?;
    let mut tls = client_handshake(&mut tcp, cfg).map_err(ForwardError::Tls)?;
    RevocationCheck::current()
        .run(tls.verified_chain(), server_name)
        .inspect_err(|_| tls.reject_peer_certificate(&mut tcp))?;
    let configs = H2Client::connect(TlsStream::new(tls, tcp))
        .and_then(|mut client| client.key_configs(server_name, path));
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

#[cfg(test)]
#[path = "../tests/unit/doh.rs"]
mod tests;
