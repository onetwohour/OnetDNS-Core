//! Apart from the upstreams' tickets, as these handshakes checked no certificate.

use std::collections::hash_map::RandomState;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, OnceLock};

use onetdns_core::{BoundedMap, MutexExt};
use onetdns_tls::{ClientConfig, InsecureVerifier, KeyExchangePolicy, TlsSession};

use super::Encryption;
use crate::idle::server_table_bytes;

/// Refusing a classical key exchange would send the query in plaintext.
pub(crate) fn client_config(server: SocketAddr, encryption: Encryption) -> ClientConfig {
    let resumes = encryption == Encryption::Doq;
    let session = resumes.then(|| table().take(server, onetdns_core::unix_now_ms()));
    ClientConfig {
        server_name: server.ip().to_string(),
        verify_name: false,
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        alpn: vec![encryption.name().into()],
        client_cert: None,
        session: session.flatten(),
        enable_early_data: resumes,
        send_key_share: true,
        key_exchange: KeyExchangePolicy::PreferHybrid,
    }
}

/// A server gets no more tickets than it had connections at once.
pub(crate) fn keep(server: SocketAddr, ticket: TlsSession, replaces: bool) {
    table().keep(server, ticket, replaces);
}

fn table() -> MutexGuard<'static, Tickets> {
    static TICKETS: OnceLock<Mutex<Tickets>> = OnceLock::new();
    TICKETS
        .get_or_init(|| Mutex::new(Tickets::new(server_table_bytes())))
        .lock_recover()
}

/// Charged by bytes: a server picks the size, and an attacker picks the servers.
struct Tickets(BoundedMap<SocketAddr, Vec<TlsSession>>);

impl Tickets {
    const PLACE: usize = BoundedMap::<SocketAddr, Vec<TlsSession>>::ENTRY_BYTES;

    /// The count never binds before the bytes do.
    fn new(bytes: usize) -> Self {
        let lightest = Self::PLACE + size_of::<TlsSession>();
        Self(BoundedMap::weighted(
            bytes / lightest,
            bytes,
            RandomState::new(),
        ))
    }

    /// RFC 9539: each ticket is used once.
    fn take(&mut self, server: SocketAddr, now_ms: u64) -> Option<TlsSession> {
        let stack = self.0.get_mut(&server)?;
        stack.retain(|ticket| ticket.is_fresh(now_ms));
        let ticket = stack.pop();
        if stack.is_empty() {
            self.0.pop(&server);
        }
        ticket
    }

    fn keep(&mut self, server: SocketAddr, new: TlsSession, replaces: bool) {
        let held = self.0.peek_mut(&server).map(std::mem::take);
        let mut stack = held.unwrap_or_default();
        if replaces {
            stack.pop();
        }
        stack.push(new);
        let bytes = Self::PLACE + stack.iter().map(TlsSession::footprint).sum::<usize>();
        self.0.put_weighted(server, stack, bytes);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/opportunistic/tickets.rs"]
mod tests;
