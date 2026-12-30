//! Packet protection keys per space, the limits on their use, 1-RTT key updates, and discarding
//! finished spaces.

use onetdns_tls::engine::{Level, SecretPair};

use super::error::QuicError;
use super::spaces::{APP, HANDSHAKE, INITIAL};
use super::{Connection, Role};
use crate::initial_secrets;
use crate::packet::{self, OpenError, Unsealed};
use crate::protect::{PacketKey, Suite, TrafficSecret};

pub(super) fn level_space(level: Level) -> usize {
    match level {
        Level::Initial => INITIAL,
        Level::Handshake => HANDSHAKE,
        Level::Application => APP,
    }
}

/// What 1-RTT key updates need: RFC 9001 derives each phase's secret from the one before. The next
/// receive key is made ahead, since making it when a packet calls for it would let the time taken
/// to open a packet tell whether its Key Phase bit was flipped.
pub(super) struct KeyUpdate {
    send_secret: TrafficSecret,
    /// The number of the send key's first packet. RFC 9001 lets the key change again once the peer
    /// acknowledges a packet at or past it.
    send_start: u64,
    /// Packets the send key has sealed, which RFC 9001 caps.
    sealed: u64,
    /// The secret `next_recv` comes from.
    next_recv_secret: TrafficSecret,
    next_recv: PacketKey,
}

impl KeyUpdate {
    fn new(suite: Suite, send_secret: &[u8], recv_secret: &[u8], next_pn: u64) -> Self {
        let next_recv_secret = suite.next_secret(recv_secret);
        Self {
            send_secret: TrafficSecret::new(send_secret),
            send_start: next_pn,
            sealed: 0,
            next_recv: suite.packet_key(&next_recv_secret),
            next_recv_secret,
        }
    }

    /// Moves the send secret to the next phase, whose first packet is `next_pn`, and returns that
    /// phase's key.
    fn next_send(&mut self, suite: Suite, next_pn: u64) -> PacketKey {
        self.send_secret = suite.next_secret(&self.send_secret);
        self.send_start = next_pn;
        self.sealed = 0;
        suite.packet_key(&self.send_secret)
    }

    /// Returns the next receive key and makes the one after it.
    fn take_next_recv(&mut self, suite: Suite) -> PacketKey {
        self.next_recv_secret = suite.next_secret(&self.next_recv_secret);
        let after = suite.packet_key(&self.next_recv_secret);
        std::mem::replace(&mut self.next_recv, after)
    }
}

impl Connection {
    pub(super) fn install_initial_keys(&mut self, dcid: &[u8]) {
        let (client_secret, server_secret) = initial_secrets(dcid);
        let (send, recv) = match self.role {
            Role::Server => (server_secret, client_secret),
            Role::Client => (client_secret, server_secret),
        };
        if let Some(initial) = self.spaces.get_mut(INITIAL) {
            initial.send_keys = Some(Suite::INITIAL.keys(&send));
            initial.recv_keys = Some(Suite::INITIAL.keys(&recv));
        }
    }

    /// A suite TLS does not negotiate gets no keys, so the handshake goes no further.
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
            Role::Server => (&sp.server.secret, &sp.client.secret),
            Role::Client => (&sp.client.secret, &sp.server.secret),
        };
        state.send_keys = Some(suite.keys(send));
        state.recv_keys = Some(suite.keys(recv));
        if space == APP {
            self.key_update = Some(KeyUpdate::new(suite, send, recv, state.next_pn));
        }
    }

    /// Moves the send key to the next phase where RFC 9001 allows it: once the handshake is
    /// confirmed and the peer has acknowledged a packet the current key sealed, which shows the peer
    /// holds that key.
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

    /// Whether the 1-RTT key may seal one more packet. RFC 9001 caps the packets one key may seal,
    /// so a key at the cap is updated first; false when it may not be updated yet, after which no
    /// packet may go out.
    pub(super) fn one_rtt_key_ready(&mut self) -> bool {
        let Some(update) = &self.key_update else {
            return false;
        };
        update.sealed < self.suite.confidentiality_limit() || self.initiate_key_update()
    }

    /// Seals a 1-RTT packet started once [`Connection::one_rtt_key_ready`] held, and takes its
    /// number.
    pub(super) fn seal_one_rtt(&mut self, buf: &mut Vec<u8>, packet: &Unsealed) {
        self.spaces.app.seal(buf, packet);
        if let Some(update) = &mut self.key_update {
            update.sealed += 1;
        }
    }

    /// The peer moved to the next phase: its packets open with the next receive key from now on,
    /// and this side's send key follows unless it moved first.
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

    /// Returns the packet and whether the peer moved to the next key phase; None without 1-RTT
    /// keys, for a packet that does not open, or for a next-phase packet before the handshake
    /// completes, since a peer may update keys only after that.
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
            // Checked after opening, so the time taken does not tell whether the bit was flipped.
            Ok((packet, next_phase)) => {
                Ok((self.handshake_complete || !next_phase).then_some((packet, next_phase)))
            }
            Err(error) => self.note_unopened(error).map(|()| None),
        }
    }

    /// RFC 9001 closes a connection once more of the packets it receives fail authentication,
    /// under any key, than its AEAD allows.
    pub(super) fn note_unopened(&mut self, error: OpenError) -> Result<(), QuicError> {
        if error == OpenError::Unauthenticated {
            self.auth_failures += 1;
            if self.auth_failures > self.suite.integrity_limit() {
                return Err(QuicError::AeadLimit);
            }
        }
        Ok(())
    }

    /// At the points RFC 9001 sets: a server drops Initial when it processes its first Handshake
    /// packet, and both sides drop Handshake once the handshake is confirmed. A client drops
    /// Initial when it sends its first Handshake packet, which next_datagram handles. A server has
    /// to drop the early data keys soon after the handshake, too.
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

    /// Its remaining packets will never be acknowledged or declared lost, so they leave bytes in
    /// flight and the PTO count resets. Otherwise retransmissions of a finished handshake would get
    /// ahead of the application PTO.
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
