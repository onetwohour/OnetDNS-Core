//! TLS toward authoritative servers, whose certificates are not checked, and the tickets that
//! resume it. They are kept apart from the upstreams' tickets: resuming skips the certificate
//! check, and these handshakes checked none.

use std::collections::hash_map::RandomState;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard, OnceLock};

use onetdns_core::{BoundedMap, MutexExt};
use onetdns_tls::{ClientConfig, InsecureVerifier, KeyExchangePolicy, TlsSession};

use super::Encryption;
use crate::idle::server_table_bytes;

/// Any certificate and no SNI: there is no name to check against. DoQ resumes with the query in
/// early data; DoT does not resume, since without early data that saves no round trip. A classical
/// key exchange is still taken: refusing it would send the query in plaintext.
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

/// Keeps `ticket` for the next connection to `server`. It `replaces` the newest when that came over
/// the same connection, so a server has no more tickets than it had connections at once, however
/// many it sends.
pub(crate) fn keep(server: SocketAddr, ticket: TlsSession, replaces: bool) {
    table().keep(server, ticket, replaces);
}

fn table() -> MutexGuard<'static, Tickets> {
    static TICKETS: OnceLock<Mutex<Tickets>> = OnceLock::new();
    TICKETS
        .get_or_init(|| Mutex::new(Tickets::new(server_table_bytes())))
        .lock_recover()
}

/// The tickets of each server. A server picks how big its tickets are and an attacker picks the
/// servers, so each server is charged what its tickets hold.
struct Tickets(BoundedMap<SocketAddr, Vec<TlsSession>>);

impl Tickets {
    /// What a server takes in the table apart from its tickets.
    const PLACE: usize = BoundedMap::<SocketAddr, Vec<TlsSession>>::ENTRY_BYTES;

    /// No server weighs less than its place and one session, so the count never binds before the
    /// bytes do.
    fn new(bytes: usize) -> Self {
        let lightest = Self::PLACE + size_of::<TlsSession>();
        Self(BoundedMap::weighted(
            bytes / lightest,
            bytes,
            RandomState::new(),
        ))
    }

    /// Each ticket is used once (RFC 9539), newest first.
    fn take(&mut self, server: SocketAddr, now_ms: u64) -> Option<TlsSession> {
        let stack = self.0.get_mut(&server)?;
        stack.retain(|ticket| ticket.is_fresh(now_ms));
        let ticket = stack.pop();
        if stack.is_empty() {
            self.0.pop(&server);
        }
        ticket
    }

    /// A server whose tickets weigh too much loses them.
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
