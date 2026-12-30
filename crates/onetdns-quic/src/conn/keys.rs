//! Packet protection keys per space, the limits on their use, 1-RTT key updates, and discarding
//! finished spaces.

use onetdns_tls::engine::{Level, SecretPair};
use zeroize::Zeroizing;

use super::error::QuicError;
use super::{Connection, Role, APP, HANDSHAKE, INITIAL};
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

/// What 1-RTT key updates need: RFC 9001 derives each phase's secret from the one before. The next
/// receive key is made ahead, since making it when a packet calls for it would let the time taken
/// to open a packet tell whether its Key Phase bit was flipped.
pub(super) struct KeyUpdate {
    send_secret: Zeroizing<Vec<u8>>,
    /// The number of the send key's first packet. RFC 9001 lets the key change again once the peer
    /// acknowledges a packet at or past it.
    send_start: u64,
    /// Packets the send key has sealed, which RFC 9001 caps.
    sealed: u64,
    /// The secret `next_recv` comes from.
    next_recv_secret: Zeroizing<Vec<u8>>,
    next_recv: PacketKey,
}

impl KeyUpdate {
    fn new(suite: Suite, send_secret: &[u8], recv_secret: &[u8], next_pn: u64) -> Self {
        let next_recv_secret = suite.next_secret(recv_secret);
        Self {
            send_secret: Zeroizing::new(send_secret.to_vec()),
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

    pub(super) fn retained_bytes(&self) -> usize {
        self.send_secret
            .capacity()
            .saturating_add(self.next_recv_secret.capacity())
            .saturating_add(self.next_recv.heap_bytes())
    }
}

impl Connection {
    pub(super) fn install_initial_keys(&mut self, dcid: &[u8]) {
        let (client_secret, server_secret) = initial_secrets(dcid);
        let (send, recv) = match self.role {
            Role::Server => (server_secret, client_secret),
            Role::Client => (client_secret, server_secret),
        };
        self.spaces[INITIAL].send_keys = Some(Suite::INITIAL.keys(&send));
        self.spaces[INITIAL].recv_keys = Some(Suite::INITIAL.keys(&recv));
    }

    /// A suite TLS does not negotiate gets no keys, so the handshake goes no further.
    pub(super) fn install_secrets(&mut self, sp: SecretPair) {
        let space = level_space(sp.level);
        if self.spaces[space].discarded {
            return;
        }
        let Some(suite) = Suite::from_tls(sp.client.suite) else {
            return;
        };
        self.suite = suite;
        let (send, recv) = match self.role {
            Role::Server => (&sp.server.secret, &sp.client.secret),
            Role::Client => (&sp.client.secret, &sp.server.secret),
        };
        self.spaces[space].send_keys = Some(suite.keys(send));
        self.spaces[space].recv_keys = Some(suite.keys(recv));
        if space == APP {
            let next_pn = self.spaces[APP].next_pn;
            self.key_update = Some(KeyUpdate::new(suite, send, recv, next_pn));
        }
    }

    /// Moves the send key to the next phase where RFC 9001 allows it: once the handshake is
    /// confirmed and the peer has acknowledged a packet the current key sealed, which shows the peer
    /// holds that key.
    pub(super) fn initiate_key_update(&mut self) -> bool {
        let Some(update) = &self.key_update else {
            return false;
        };
        let acknowledged = self.spaces[APP]
            .largest_acked
            .is_some_and(|pn| pn >= update.send_start);
        if !self.handshake_confirmed || !acknowledged {
            return false;
        }
        self.update_send_key();
        true
    }

    fn update_send_key(&mut self) {
        let next_pn = self.spaces[APP].next_pn;
        let (Some(update), Some(keys)) = (
            self.key_update.as_mut(),
            self.spaces[APP].send_keys.as_mut(),
        ) else {
            return;
        };
        keys.packet = update.next_send(self.suite, next_pn);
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
        let (Some(keys), Some(update)) = (
            self.spaces[APP].send_keys.as_ref(),
            self.key_update.as_mut(),
        ) else {
            unreachable!("A ready 1-RTT key has both");
        };
        packet::seal(keys, buf, packet);
        update.sealed += 1;
        self.spaces[APP].next_pn += 1;
    }

    /// The peer moved to the next phase: its packets open with the next receive key from now on,
    /// and this side's send key follows unless it moved first.
    pub(super) fn commit_key_update(&mut self) {
        let (Some(update), Some(recv)) = (
            self.key_update.as_mut(),
            self.spaces[APP].recv_keys.as_mut(),
        ) else {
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
        let (Some(keys), Some(update)) = (
            self.spaces[APP].recv_keys.as_ref(),
            self.key_update.as_ref(),
        ) else {
            return Ok(None);
        };
        let largest = self.spaces[APP].largest_recv.unwrap_or(0);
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
    /// Initial when it sends its first Handshake packet, which flush handles.
    pub(super) fn discard_finished_spaces(&mut self) {
        if self.role == Role::Server
            && !self.spaces[INITIAL].discarded
            && self.spaces[HANDSHAKE].largest_recv.is_some()
        {
            self.discard_space(INITIAL);
        }
        if self.handshake_confirmed {
            for space in [INITIAL, HANDSHAKE] {
                if !self.spaces[space].discarded {
                    self.discard_space(space);
                }
            }
        }
    }

    /// Its remaining packets will never be acknowledged or declared lost, so they leave bytes in
    /// flight and the PTO count resets. Otherwise retransmissions of a finished handshake would get
    /// ahead of the application PTO.
    pub(super) fn discard_space(&mut self, space: usize) {
        let dropped = std::mem::take(&mut self.spaces[space]);
        self.leave_flight(dropped.sent.in_flight());
        self.spaces[space].discarded = true;
        self.pto_count = 0;
    }
}

#[cfg(test)]
#[path = "../../tests/unit/conn/keys.rs"]
mod tests;
