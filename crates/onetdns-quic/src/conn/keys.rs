use onetdns_tls::engine::{Level, SecretPair};
use onetdns_tls::kdf::{Derived, Kdf};

use super::error::QuicError;
use super::spaces::{APP, HANDSHAKE, INITIAL};
use super::{Connection, Role};
use crate::initial_secrets;
use crate::packet::{self, OpenError, Unsealed};
use crate::protect::{PacketKey, Suite};

pub(super) fn level_space(level: Level) -> usize {
    match level {
        Level::Initial => INITIAL,
        Level::Handshake => HANDSHAKE,
        Level::Application => APP,
    }
}

/// The next receive key is made ahead, or timing would tell if the Key Phase bit flipped.
pub(super) struct KeyUpdate {
    send_secret: Derived,
    /// RFC 9001: the key may change once the peer acknowledges a packet at or past it.
    send_start: u64,
    sealed: u64,
    next_recv_secret: Derived,
    next_recv: PacketKey,
}

impl KeyUpdate {
    fn new(suite: Suite, send_secret: Derived, recv: &Kdf, next_pn: u64) -> Self {
        let (next_recv_secret, next_recv) = updated(suite, recv);
        Self {
            send_secret,
            send_start: next_pn,
            sealed: 0,
            next_recv_secret,
            next_recv,
        }
    }

    fn next_send(&mut self, suite: Suite, next_pn: u64) -> PacketKey {
        let (secret, key) = updated(suite, &suite.kdf(&self.send_secret));
        self.send_secret = secret;
        self.send_start = next_pn;
        self.sealed = 0;
        key
    }

    fn take_next_recv(&mut self, suite: Suite) -> PacketKey {
        let (secret, after) = updated(suite, &suite.kdf(&self.next_recv_secret));
        self.next_recv_secret = secret;
        std::mem::replace(&mut self.next_recv, after)
    }
}

fn updated(suite: Suite, secret: &Kdf) -> (Derived, PacketKey) {
    let next = secret.derive("quic ku", b"");
    let key = suite.packet_key(&suite.kdf(&next));
    (next, key)
}

impl Connection {
    pub(super) fn install_initial_keys(&mut self, dcid: &[u8]) {
        let [client, server] =
            initial_secrets(dcid).map(|secret| Suite::INITIAL.keys(&Suite::INITIAL.kdf(&secret)));
        let (send, recv) = match self.role {
            Role::Server => (server, client),
            Role::Client => (client, server),
        };
        if let Some(initial) = self.spaces.get_mut(INITIAL) {
            initial.send_keys = Some(send);
            initial.recv_keys = Some(recv);
        }
    }

    pub(super) fn install_secrets(&mut self, sp: SecretPair) {
        let space = level_space(sp.level);
        let Some(state) = self.spaces.get_mut(space) else {
            return;
        };
        let Some(suite) = Suite::from_tls(sp.client.suite) else {
            return;
        };
        self.suite = suite;
        let (send, recv) = match self.role {
            Role::Server => (sp.server.secret, sp.client.secret),
            Role::Client => (sp.client.secret, sp.server.secret),
        };
        let recv = suite.kdf(&recv);
        state.send_keys = Some(suite.keys(&suite.kdf(&send)));
        state.recv_keys = Some(suite.keys(&recv));
        if space == APP {
            self.key_update = Some(KeyUpdate::new(suite, send, &recv, state.next_pn));
        }
    }

    /// RFC 9001: only once the peer has acknowledged a packet of the current key.
    pub(super) fn initiate_key_update(&mut self) -> bool {
        let Some(update) = &self.key_update else {
            return false;
        };
        let acknowledged = self
            .spaces
            .app
            .largest_acked
            .is_some_and(|pn| pn >= update.send_start);
        if !self.handshake_confirmed || !acknowledged {
            return false;
        }
        self.update_send_key();
        true
    }

    fn update_send_key(&mut self) {
        let app = &mut self.spaces.app;
        let (Some(update), Some(keys)) = (&mut self.key_update, &mut app.send_keys) else {
            return;
        };
        keys.packet = update.next_send(self.suite, app.next_pn);
        self.send_key_phase = !self.send_key_phase;
    }

    /// RFC 9001 caps the packets one key may seal.
    pub(super) fn one_rtt_key_ready(&mut self) -> bool {
        let Some(update) = &self.key_update else {
            return false;
        };
        update.sealed < self.suite.confidentiality_limit() || self.initiate_key_update()
    }

    pub(super) fn seal_one_rtt(&mut self, buf: &mut Vec<u8>, packet: &Unsealed) {
        self.spaces.app.seal(buf, packet);
        if let Some(update) = &mut self.key_update {
            update.sealed += 1;
        }
    }

    pub(super) fn commit_key_update(&mut self) {
        let recv = &mut self.spaces.app.recv_keys;
        let (Some(update), Some(recv)) = (&mut self.key_update, recv) else {
            return;
        };
        recv.packet = update.take_next_recv(self.suite);
        self.recv_key_phase = !self.recv_key_phase;
        if self.send_key_phase != self.recv_key_phase {
            self.update_send_key();
        }
    }

    /// A peer may update keys only after the handshake completes.
    pub(super) fn unprotect_one_rtt<'a>(
        &mut self,
        pkt: &'a mut [u8],
    ) -> Result<Option<(packet::ShortPacket<'a>, bool)>, QuicError> {
        let app = &self.spaces.app;
        let (Some(keys), Some(update)) = (&app.recv_keys, &self.key_update) else {
            return Ok(None);
        };
        let largest = app.largest_recv.unwrap_or(0);
        match packet::unprotect_short(
            keys,
            &update.next_recv,
            self.recv_key_phase,
            pkt,
            self.local_cid.len(),
            largest,
        ) {
            // After opening, so the time taken does not tell whether the bit was flipped.
            Ok((packet, next_phase)) => {
                Ok((self.handshake_complete || !next_phase).then_some((packet, next_phase)))
            }
            Err(error) => self.note_unopened(error).map(|()| None),
        }
    }

    /// RFC 9001 caps failed authentications over all keys.
    pub(super) fn note_unopened(&mut self, error: OpenError) -> Result<(), QuicError> {
        if error == OpenError::Unauthenticated {
            self.auth_failures += 1;
            if self.auth_failures > self.suite.integrity_limit() {
                return Err(QuicError::AeadLimit);
            }
        }
        Ok(())
    }

    /// RFC 9001 sets these points.
    pub(super) fn discard_finished_spaces(&mut self) {
        let handshake = self.spaces.get(HANDSHAKE);
        if self.role == Role::Server && handshake.is_some_and(|state| state.largest_recv.is_some())
        {
            self.discard_space(INITIAL);
        }
        if self.handshake_confirmed {
            self.discard_space(INITIAL);
            self.discard_space(HANDSHAKE);
            self.opening = None;
        }
    }

    /// Its packets will never be acknowledged, so they leave bytes in flight.
    pub(super) fn discard_space(&mut self, space: usize) {
        if let Some(dropped) = self.spaces.discard(space) {
            self.leave_flight(dropped.sent.in_flight());
            self.pto_count = 0;
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/keys.rs"]
mod tests;
