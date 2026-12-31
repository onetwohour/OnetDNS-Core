use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use onetdns_tls::{ClientConfig, TlsConnection, TlsSession, TrustStore};

use crate::connect::TlsKey;

thread_local! {
    static SESSIONS: RefCell<HashMap<TlsKey, TlsSession>> = RefCell::new(HashMap::new());
}

pub(crate) fn keep_session(key: &TlsKey, tls: &mut TlsConnection) {
    if let Some(session) = tls.take_session() {
        SESSIONS.with(|sessions| sessions.borrow_mut().insert(key.clone(), session));
    }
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

#[cfg(test)]
#[path = "../tests/unit/dot.rs"]
mod tests;
