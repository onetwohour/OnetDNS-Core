//! Packet protection keys per space, 1-RTT key updates, and discarding finished spaces.

use onetdns_tls::engine::{Level, SecretPair};
use zeroize::Zeroizing;

use super::{Connection, Role, APP, HANDSHAKE, INITIAL};
use crate::initial_secrets;
use crate::packet;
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
    suite: Suite,
    send_secret: Zeroizing<Vec<u8>>,
    /// The secret `next_recv` comes from.
    next_recv_secret: Zeroizing<Vec<u8>>,
    next_recv: PacketKey,
}

impl KeyUpdate {
    fn new(suite: Suite, send_secret: &[u8], recv_secret: &[u8]) -> Self {
        let next_recv_secret = suite.next_secret(recv_secret);
        Self {
            suite,
            send_secret: Zeroizing::new(send_secret.to_vec()),
            next_recv: suite.packet_key(&next_recv_secret),
            next_recv_secret,
        }
    }

    /// Moves the send secret to the next phase and returns that phase's key.
    fn next_send(&mut self) -> PacketKey {
        self.send_secret = self.suite.next_secret(&self.send_secret);
        self.suite.packet_key(&self.send_secret)
    }

    /// Returns the next receive key and makes the one after it.
    fn take_next_recv(&mut self) -> PacketKey {
        self.next_recv_secret = self.suite.next_secret(&self.next_recv_secret);
        let after = self.suite.packet_key(&self.next_recv_secret);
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
        let (send, recv) = match self.role {
            Role::Server => (&sp.server.secret, &sp.client.secret),
            Role::Client => (&sp.client.secret, &sp.server.secret),
        };
        self.spaces[space].send_keys = Some(suite.keys(send));
        self.spaces[space].recv_keys = Some(suite.keys(recv));
        if space == APP {
            self.key_update = Some(KeyUpdate::new(suite, send, recv));
        }
    }

    /// Both generations are kept for a while, since packets under the old key can still arrive.
    pub fn initiate_key_update(&mut self) -> bool {
        if !self.key_update_allowed {
            return false;
        }
        let (Some(update), Some(keys)) = (
            self.key_update.as_mut(),
            self.spaces[APP].send_keys.as_mut(),
        ) else {
            return false;
        };
        keys.packet = update.next_send();
        self.send_key_phase = !self.send_key_phase;
        true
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
        recv.packet = update.take_next_recv();
        self.recv_key_phase = !self.recv_key_phase;
        if self.send_key_phase != self.recv_key_phase {
            if let Some(send) = self.spaces[APP].send_keys.as_mut() {
                send.packet = update.next_send();
                self.send_key_phase = !self.send_key_phase;
            }
        }
    }

    /// Returns the packet and whether the peer moved to the next key phase; None without 1-RTT
    /// keys, on authentication failure, or for a next-phase packet before key updates are allowed.
    pub(super) fn unprotect_one_rtt(&self, pkt: &[u8]) -> Option<(packet::ShortPacket, bool)> {
        let keys = self.spaces[APP].recv_keys.as_ref()?;
        let update = self.key_update.as_ref()?;
        let largest = self.spaces[APP].largest_recv.unwrap_or(0);
        let (packet, next_phase) = packet::unprotect_short(
            keys,
            &update.next_recv,
            self.recv_key_phase,
            pkt,
            self.local_cid.len(),
            largest,
        )?;
        // Checked after opening, so the time taken does not tell whether the bit was flipped.
        (self.key_update_allowed || !next_phase).then_some((packet, next_phase))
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
        let in_flight = dropped
            .sent
            .iter()
            .fold(0u64, |sum, packet| sum.saturating_add(packet.size));
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(in_flight);
        self.spaces[space].discarded = true;
        self.pto_count = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_tls::engine::Secret;
    use onetdns_tls::msg::consts::TLS_AES_256_GCM_SHA384;

    use crate::conn::testing::{client_cfg, established_doq_pair, pump, server_cfg};
    use crate::packet::ptype;
    use crate::params::TransportParams;

    #[test]
    /// RFC 9001 derives packet keys with the hash of the negotiated suite; protect.rs checks the
    /// SHA-384 derivation itself.
    fn keys_follow_the_negotiated_suite() {
        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        let secret: Vec<u8> = (0..48).collect();
        let pair = |level| SecretPair {
            level,
            client: Secret {
                suite: TLS_AES_256_GCM_SHA384,
                secret: secret.clone(),
            },
            server: Secret {
                suite: TLS_AES_256_GCM_SHA384,
                secret: secret.clone(),
            },
        };
        let suite = Suite::from_tls(TLS_AES_256_GCM_SHA384).unwrap();
        server.install_secrets(pair(Level::Handshake));
        let sealed = packet::protect_long(
            &suite.keys(&secret),
            ptype::HANDSHAKE,
            b"SERVERID",
            b"CLIENTID",
            &[],
            0,
            4,
            b"handshake",
        );
        let recv = server.spaces[HANDSHAKE].recv_keys.as_ref().unwrap();
        let opened = packet::unprotect_long(recv, &sealed, 0)
            .expect("Handshake 수신 키는 협상한 스위트로 유도해야 합니다");
        assert_eq!(opened.payload, b"handshake");

        server.install_secrets(pair(Level::Application));
        server.key_update_allowed = true;
        assert!(server.initiate_key_update());
        let send = server.spaces[APP].send_keys.as_ref().unwrap();
        let sealed = packet::protect_short(send, b"CLIENTID", 0, 4, b"updated", true);
        let mut expected = suite.keys(&secret);
        expected.packet = suite.packet_key(&suite.next_secret(&secret));
        let (opened, _) = packet::unprotect_short(&expected, &expected.packet, true, &sealed, 8, 0)
            .expect("키 업데이트는 다음 비밀값의 키로 바꾸고 헤더 보호 키는 그대로 둬야 합니다");
        assert_eq!(opened.payload, b"updated");
    }

    #[test]
    /// The next receive key opens the packet, but before key updates are allowed it is dropped and
    /// the phase stays.
    fn next_phase_packet_before_key_updates_are_allowed_is_dropped() {
        let (mut client, mut server) = established_doq_pair();
        server.key_update_allowed = false;
        assert!(client.initiate_key_update());
        client.send_dns_message(0, b"\xAB\xCD Q").unwrap();
        while let Some(dg) = client.next_datagram() {
            server.recv_datagram(&dg).unwrap();
        }
        assert!(
            server.take_stream_requests().is_empty(),
            "키 업데이트가 허용되기 전의 다음 단계 패킷은 버려야 합니다"
        );
        assert!(!server.recv_key_phase);
    }

    #[test]
    fn key_update_rotates_and_keeps_data_flowing() {
        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        let mut client = Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            b"INITDCID".to_vec(),
            b"CLIENTID".to_vec(),
            TransportParams::server_defaults(),
        )
        .unwrap();
        pump(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert!(client.key_update_allowed && server.key_update_allowed);

        client.send_dns_message(0, b"\xAB\xCD Q1").unwrap();
        while let Some(dg) = client.next_datagram() {
            server.recv_datagram(&dg).unwrap();
        }
        assert_eq!(server.take_stream_requests().len(), 1);

        let before = client.send_key_phase;
        assert!(client.initiate_key_update(), "확인 후 키 업데이트 허용");
        assert_ne!(client.send_key_phase, before, "송신 페이즈 토글");

        client.send_dns_message(4, b"\xAB\xCD Q2-after-KU").unwrap();
        while let Some(dg) = client.next_datagram() {
            server.recv_datagram(&dg).unwrap();
        }
        let reqs = server.take_stream_requests();
        assert_eq!(reqs.len(), 1, "키 업데이트 후에도 질의 도착");
        assert_eq!(reqs[0].1, b"\xAB\xCD Q2-after-KU");
        assert_eq!(
            server.recv_key_phase, client.send_key_phase,
            "서버 수신 페이즈가 따라옴"
        );

        server.send_dns_message(4, b"\xAB\xCD R2").unwrap();
        while let Some(dg) = server.next_datagram() {
            client.recv_datagram(&dg).unwrap();
        }
        let resps = client.take_stream_requests();
        assert_eq!(resps.len(), 1);
        assert_eq!(resps[0].1, b"\xAB\xCD R2");
        assert_eq!(
            client.recv_key_phase, client.send_key_phase,
            "서버도 다음 단계 키로 답해야 합니다"
        );
    }

    #[test]
    /// Kept, retransmissions of the finished handshake would take the PTO ahead of application
    /// data, and keys and reassembly buffers would stay for the connection's lifetime.
    fn confirmed_handshake_discards_initial_and_handshake_spaces() {
        let (client, server) = established_doq_pair();
        for conn in [&client, &server] {
            for space in [INITIAL, HANDSHAKE] {
                let state = &conn.spaces[space];
                assert!(state.discarded, "{:?} 쪽 {space} 공간", conn.role);
                assert!(state.send_keys.is_none() && state.recv_keys.is_none());
                assert!(state.sent.is_empty() && state.rtx.is_empty());
            }
            let app_in_flight: u64 = conn.spaces[APP].sent.iter().map(|packet| packet.size).sum();
            assert_eq!(conn.bytes_in_flight, app_in_flight);
        }
    }

    #[test]
    fn late_initial_does_not_restore_discarded_keys() {
        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        let mut client = Connection::new_client(
            client_cfg(vec![b"doq".to_vec()]),
            b"INITDCID".to_vec(),
            b"CLIENTID".to_vec(),
            TransportParams::server_defaults(),
        )
        .unwrap();
        let first_flight = client.next_datagram().expect("첫 Initial");
        server.recv_datagram(&first_flight).unwrap();
        pump(&mut client, &mut server);
        assert!(server.spaces[INITIAL].discarded);

        server.recv_datagram(&first_flight).unwrap();
        assert!(server.spaces[INITIAL].recv_keys.is_none());
        assert!(server.spaces[INITIAL].send_keys.is_none());
        assert!(!server.is_closed());
        assert!(server.next_datagram().is_none());
    }
}
