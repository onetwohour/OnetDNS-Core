//! Packet protection keys per space, 1-RTT key updates, and discarding finished spaces.

use onetdns_tls::engine::{Level, SecretPair};
use onetdns_tls::keyschedule::{suite_params, Hash};
use onetdns_tls::msg::consts::{
    TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256,
};

use super::{Connection, Role, APP, HANDSHAKE, INITIAL};
use crate::packet;
use crate::protect::Aead;
use crate::{derive_packet_keys, derive_updated_kv, initial_secrets, next_key_update_secret};

pub(super) fn level_space(level: Level) -> usize {
    match level {
        Level::Initial => INITIAL,
        Level::Handshake => HANDSHAKE,
        Level::Application => APP,
    }
}

/// The AEAD, the hash every key is derived with, and the key length of a TLS 1.3 suite. None for a
/// suite TLS does not negotiate: no keys are installed for it, so the handshake goes no further.
pub(super) fn suite_keys(suite: u16) -> Option<(Aead, Hash, usize)> {
    let aead = match suite {
        TLS_AES_128_GCM_SHA256 => Aead::Aes128Gcm,
        TLS_AES_256_GCM_SHA384 => Aead::Aes256Gcm,
        TLS_CHACHA20_POLY1305_SHA256 => Aead::ChaCha20Poly1305,
        _ => return None,
    };
    let (hash, key_len) = suite_params(suite)?;
    Some((aead, hash, key_len))
}

impl Connection {
    pub(super) fn install_initial_keys(&mut self, dcid: &[u8]) {
        let (client_secret, server_secret) = initial_secrets(dcid);
        let (send, recv) = match self.role {
            Role::Server => (server_secret, client_secret),
            Role::Client => (client_secret, server_secret),
        };
        let initial = |secret: &[u8]| derive_packet_keys(Hash::Sha256, secret, 16);
        self.spaces[INITIAL].send_keys = Some((Aead::Aes128Gcm, initial(&send)));
        self.spaces[INITIAL].recv_keys = Some((Aead::Aes128Gcm, initial(&recv)));
    }

    pub(super) fn install_secrets(&mut self, sp: SecretPair) {
        let space = level_space(sp.level);
        if self.spaces[space].discarded {
            return;
        }
        let Some((aead, hash, klen)) = suite_keys(sp.client.suite) else {
            return;
        };
        let (send, recv) = match self.role {
            Role::Server => (&sp.server.secret, &sp.client.secret),
            Role::Client => (&sp.client.secret, &sp.server.secret),
        };
        self.spaces[space].send_keys = Some((aead, derive_packet_keys(hash, send, klen)));
        self.spaces[space].recv_keys = Some((aead, derive_packet_keys(hash, recv, klen)));

        if space == APP {
            use zeroize::Zeroize;
            self.app_send_secret.zeroize();
            self.app_recv_secret.zeroize();
            self.app_send_secret = send.clone();
            self.app_recv_secret = recv.clone();
            self.app_suite = sp.client.suite;
        }
    }

    /// Both generations are kept for a while, since packets under the old key can still arrive.
    pub fn initiate_key_update(&mut self) -> bool {
        if !self.key_update_allowed || self.app_send_secret.is_empty() {
            return false;
        }
        let Some((_, hash, klen)) = suite_keys(self.app_suite) else {
            return false;
        };
        let (aead, hp) = match &self.spaces[APP].send_keys {
            Some((aead, keys)) => (*aead, keys.hp.clone()),
            None => return false,
        };
        let next = next_key_update_secret(hash, &self.app_send_secret);
        self.spaces[APP].send_keys = Some((aead, derive_updated_kv(hash, &next, klen, hp)));
        use zeroize::Zeroize;
        self.app_send_secret.zeroize();
        self.app_send_secret = next;
        self.send_key_phase = !self.send_key_phase;
        true
    }

    pub(super) fn commit_key_update(&mut self) {
        let Some((_, hash, klen)) = suite_keys(self.app_suite) else {
            return;
        };

        if let Some((aead, keys)) = self.spaces[APP].recv_keys.clone() {
            let next = next_key_update_secret(hash, &self.app_recv_secret);
            self.spaces[APP].recv_keys =
                Some((aead, derive_updated_kv(hash, &next, klen, keys.hp.clone())));
            use zeroize::Zeroize;
            self.app_recv_secret.zeroize();
            self.app_recv_secret = next;
            self.recv_key_phase = !self.recv_key_phase;
        }

        if self.send_key_phase != self.recv_key_phase {
            if let Some((aead, keys)) = self.spaces[APP].send_keys.clone() {
                let next = next_key_update_secret(hash, &self.app_send_secret);
                self.spaces[APP].send_keys =
                    Some((aead, derive_updated_kv(hash, &next, klen, keys.hp.clone())));
                use zeroize::Zeroize;
                self.app_send_secret.zeroize();
                self.app_send_secret = next;
                self.send_key_phase = !self.send_key_phase;
            }
        }
    }

    /// Returns the packet and whether the peer changed keys; None without 1-RTT keys or on
    /// authentication failure.
    pub(super) fn unprotect_one_rtt(&self, pkt: &[u8]) -> Option<(packet::ShortPacket, bool)> {
        let (aead, keys) = self.spaces[APP].recv_keys.as_ref()?;
        let largest = self.spaces[APP].largest_recv.unwrap_or(0);
        let alt = if self.key_update_allowed && !self.app_recv_secret.is_empty() {
            let (_, hash, klen) = suite_keys(self.app_suite)?;
            let next = next_key_update_secret(hash, &self.app_recv_secret);
            Some(derive_updated_kv(hash, &next, klen, keys.hp.clone()))
        } else {
            None
        };
        packet::unprotect_short(
            *aead,
            keys,
            alt.as_ref(),
            self.recv_key_phase,
            pkt,
            self.local_cid.len(),
            largest,
        )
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

    use crate::conn::testing::{client_cfg, established_doq_pair, pump, server_cfg};
    use crate::params::TransportParams;
    use crate::testing::hex;

    #[test]
    /// RFC 9001 derives packet keys with the hash of the negotiated suite. It has no vectors for
    /// SHA-384; these come from an independent HKDF (Python's hashlib).
    fn aes_256_suite_derives_packet_keys_with_sha384() {
        let mut server = Connection::new_server(
            server_cfg(vec![b"doq".to_vec()]),
            b"SERVERID".to_vec(),
            TransportParams::server_defaults(),
        );
        let secret = || Secret {
            suite: TLS_AES_256_GCM_SHA384,
            secret: (0..48).collect(),
        };
        let hp = hex("307135de335efef95873468a03d3dfa1e38050df7cc6ab7f22fd7aced73b66e5");
        server.install_secrets(SecretPair {
            level: Level::Handshake,
            client: secret(),
            server: secret(),
        });
        let (aead, keys) = server.spaces[HANDSHAKE].recv_keys.as_ref().unwrap();
        assert_eq!(*aead, Aead::Aes256Gcm);
        assert_eq!(
            keys.key,
            hex("95c517eea81b6469ff8f27a065fd04c1a27b3023591b93e273a9df5f921d1f68")
        );
        assert_eq!(keys.iv, hex("a8d8316bf5bb0bbfa74cbf17"));
        assert_eq!(keys.hp, hp);

        server.install_secrets(SecretPair {
            level: Level::Application,
            client: secret(),
            server: secret(),
        });
        server.key_update_allowed = true;
        assert!(server.initiate_key_update());
        let (_, updated) = server.spaces[APP].send_keys.as_ref().unwrap();
        assert_eq!(
            updated.key,
            hex("1a8ec1b9043b8a548f7780a26fd9f9cfb8f3eccf5fe64cd5879769c455e84e8c")
        );
        assert_eq!(updated.iv, hex("d710ad4869fa86124824cbb1"));
        assert_eq!(
            updated.hp, hp,
            "키 업데이트는 헤더 보호 키를 바꾸지 않습니다"
        );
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
