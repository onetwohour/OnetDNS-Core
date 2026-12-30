//! Test fixtures: client and server configurations, connected pairs, and packet inspection.

use std::ops::{Index, IndexMut};
use std::sync::Arc;

use onetdns_tls::engine::{Level, Secret, SecretPair};
use onetdns_tls::msg::consts::TLS_AES_128_GCM_SHA256;
use onetdns_tls::{ClientConfig, ServerConfig};
use p256::pkcs8::DecodePrivateKey;

use crate::cid::Cid;
use crate::conn::spaces::{SpaceState, Spaces, APP, HANDSHAKE, INITIAL};
use crate::conn::{Connection, QuicError, MAX_RETRY_TOKEN};
use crate::frame::{self, Frame};
use crate::packet::{self, ptype, Header};
use crate::params::TransportParams;
use crate::testing::{build_retry, parse_frames, protect};

pub(super) fn server_cfg(alpn: Vec<Vec<u8>>) -> Arc<ServerConfig> {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.example".to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let signing = p256::ecdsa::SigningKey::from(p256::SecretKey::from_pkcs8_der(&key_der).unwrap());
    Arc::new(ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme: 0x0403,
        sign: Arc::new(move |content| {
            use p256::ecdsa::{signature::Signer, Signature};
            let sig: Signature = signing.sign(content);
            sig.to_der().as_bytes().to_vec()
        }),
        alpn,
        client_ca: None,
        resumption: None,
        key_exchange: Default::default(),
    })
}

pub(super) fn client_cfg(alpn: Vec<Vec<u8>>) -> ClientConfig {
    ClientConfig {
        server_name: "dns.example".to_string(),
        verify_name: true,
        roots: None,
        insecure_verifier: Some(
            onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn,
        ..Default::default()
    }
}

pub(super) fn cid(id: &[u8]) -> Cid {
    Cid::new(id).unwrap()
}

impl Index<usize> for Spaces {
    type Output = SpaceState;

    fn index(&self, space: usize) -> &SpaceState {
        self.get(space).expect("버린 공간입니다")
    }
}

impl IndexMut<usize> for Spaces {
    fn index_mut(&mut self, space: usize) -> &mut SpaceState {
        self.get_mut(space).expect("버린 공간입니다")
    }
}

impl Connection {
    /// The connection ID its packets go to.
    pub(super) fn destination(&self) -> &[u8] {
        &self.peer_cids.in_use.cid
    }

    /// The next datagram in a buffer of its own.
    pub(crate) fn take_datagram(&mut self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.next_datagram(&mut out).then_some(out)
    }

    /// Takes a copy of `dg` in, so the caller keeps it as it was.
    pub(crate) fn recv_copy(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.recv_datagram(&mut dg.to_vec())
    }

    /// Builds every datagram that may go out now and drops them, as if all were lost.
    pub(crate) fn flush(&mut self) {
        let mut out = Vec::new();
        while self.next_datagram(&mut out) {}
    }
}

pub(crate) fn pump(client: &mut Connection, server: &mut Connection) {
    for _ in 0..20 {
        let mut moved = false;
        while let Some(dg) = client.take_datagram() {
            server.recv_copy(&dg).expect("server recv");
            moved = true;
        }
        while let Some(dg) = server.take_datagram() {
            client.recv_copy(&dg).expect("client recv");
            moved = true;
        }
        if !moved {
            break;
        }
    }
}

/// Stops at padding.
pub(super) fn packet_kinds(dg: &[u8]) -> Vec<&'static str> {
    let mut kinds = Vec::new();
    let mut rest = dg;
    while let Some(&first) = rest.first() {
        if first & 0x40 == 0 {
            break;
        }
        if first & 0x80 == 0 {
            kinds.push("1-RTT");
            break;
        }
        kinds.push(match (first & 0x30) >> 4 {
            ptype::INITIAL => "Initial",
            ptype::HANDSHAKE => "Handshake",
            _ => "other",
        });
        let Some(len) = packet::long_packet_len(rest) else {
            break;
        };
        rest = &rest[len..];
    }
    kinds
}

/// Decrypts with the sender's keys and lists each packet's space and frames in order. A
/// receiver stops reading a packet after CONNECTION_CLOSE, so what went out with the close
/// shows only with the sender's keys.
pub(super) fn sent_packets(sender: &Connection, dg: &[u8]) -> Vec<(usize, Vec<Frame>)> {
    let mut packets = Vec::new();
    let mut opened = dg.to_vec();
    let mut pos = 0;
    while let Some(&first) = opened.get(pos) {
        if first & 0x40 == 0 {
            break;
        }
        let rest = &mut opened[pos..];
        let (space, payload) = if first & 0x80 == 0 {
            let keys = sender
                .spaces
                .app
                .send_keys
                .as_ref()
                .expect("1-RTT 송신 키가 없습니다");
            let (pkt, _) = packet::unprotect_short(
                keys,
                &keys.packet,
                sender.send_key_phase,
                rest,
                sender.destination().len(),
                0,
            )
            .expect("1-RTT 패킷을 풀지 못했습니다");
            pos = dg.len();
            (APP, pkt.payload)
        } else {
            let space = if (first & 0x30) >> 4 == ptype::INITIAL {
                INITIAL
            } else {
                HANDSHAKE
            };
            let len = packet::long_packet_len(rest).expect("긴 헤더 길이를 읽지 못했습니다");
            let keys = sender.spaces[space]
                .send_keys
                .as_ref()
                .expect("긴 헤더 송신 키가 없습니다");
            let pkt = packet::unprotect_long(keys, &mut rest[..len], 0)
                .expect("긴 헤더 패킷을 풀지 못했습니다");
            pos += len;
            (space, pkt.payload)
        };
        let frames = parse_frames(payload).expect("프레임을 읽지 못했습니다");
        packets.push((space, frames));
    }
    packets
}

pub(super) fn sent_frames(sender: &Connection, dg: &[u8]) -> Vec<Frame> {
    sent_packets(sender, dg)
        .into_iter()
        .flat_map(|(_, frames)| frames)
        .collect()
}

/// The sender's state machine never builds frames that break the rules, so raw bytes go in
/// directly.
pub(super) fn forge_packet(sender: &mut Connection, space: usize, payload: &[u8]) -> Vec<u8> {
    forge_packet_with_bits(sender, space, payload, 0)
}

/// `forge_packet` with `bits` also set in the first byte.
pub(super) fn forge_packet_with_bits(
    sender: &mut Connection,
    space: usize,
    payload: &[u8],
    bits: u8,
) -> Vec<u8> {
    let pn = sender.spaces[space].next_pn;
    sender.spaces[space].next_pn += 1;
    let keys = sender.spaces[space]
        .send_keys
        .as_ref()
        .expect("송신 키가 없습니다");
    let (dcid, scid) = (sender.destination(), &sender.local_cid[..]);
    let long = |ptype| Header::Long {
        ptype,
        dcid,
        scid,
        token: &[],
    };
    let header = match space {
        INITIAL => long(ptype::INITIAL),
        HANDSHAKE => long(ptype::HANDSHAKE),
        _ => Header::Short {
            dcid,
            key_phase: sender.send_key_phase,
        },
    };
    protect(keys, &header, pn, 4, payload, bits)
}

pub(super) fn encode_frames(frames: &[Frame]) -> Vec<u8> {
    let mut payload = Vec::new();
    for frame in frames {
        frame::encode(&mut payload, frame);
    }
    payload
}

/// A client that received a Retry with the longest token. Returns the client and the token; the
/// Initial resent after the Retry has not been taken yet.
pub(super) fn client_after_longest_retry() -> (Connection, Vec<u8>) {
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"ORIGDCID",
        b"CLNTSCID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    let first = client.take_datagram().expect("첫 Initial 이 없습니다");
    while client.take_datagram().is_some() {}
    let header = crate::retry::parse_initial_header(&first).expect("Initial 파싱");
    let token = vec![0xab; MAX_RETRY_TOKEN];
    let retry = build_retry(header.dcid, header.scid, b"RETRYCID", &token);
    client.recv_copy(&retry).unwrap();
    (client, token)
}

/// Installs 1-RTT keys as TLS hands them over, for tests that skip the handshake.
pub(super) fn install_application_keys(conn: &mut Connection, secret: &[u8]) {
    let secret = || Secret {
        suite: TLS_AES_128_GCM_SHA256,
        secret: secret.to_vec(),
    };
    conn.install_secrets(SecretPair {
        level: Level::Application,
        client: secret(),
        server: secret(),
    });
}

/// A server that builds 1-RTT packets without a handshake.
pub(super) fn keyed_server() -> Connection {
    let mut conn = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    install_application_keys(&mut conn, &[7; 32]);
    conn.peer_cids.in_use.cid = cid(b"CLIENTID");
    conn
}

pub(crate) fn established_doq_pair() -> (Connection, Connection) {
    let mut server = Connection::new_server(
        server_cfg(vec![b"doq".to_vec()]),
        b"SERVERID",
        TransportParams::server_defaults(),
    );
    let mut client = Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap();
    pump(&mut client, &mut server);
    assert!(client.is_handshake_confirmed() && server.is_handshake_complete());
    (client, server)
}

/// Also relays the server's acknowledgment back to the client.
pub(super) fn deliver_query(client: &mut Connection, server: &mut Connection, stream: u64) {
    client.send_dns_message(stream, b"\x00\x00 QUERY").unwrap();
    while let Some(dg) = client.take_datagram() {
        server.recv_copy(&dg).unwrap();
    }
    assert_eq!(server.take_stream_requests().len(), 1);
    while let Some(dg) = server.take_datagram() {
        client.recv_copy(&dg).unwrap();
    }
}

/// 8 bytes, distinct per sequence; the peer reads short headers with the same length.
pub(super) fn issued_cid(sequence: u64) -> Cid {
    let mut id = *b"PEERCID_";
    id[7] = sequence as u8;
    cid(&id)
}

pub(super) fn issued_token(sequence: u64) -> [u8; 16] {
    [0x40 | sequence as u8; 16]
}

pub(super) fn new_cid(sequence: u64, retire_prior_to: u64) -> Frame {
    Frame::NewConnectionId {
        sequence,
        retire_prior_to,
        cid: issued_cid(sequence),
        reset_token: issued_token(sequence),
    }
}

pub(super) fn peer_sequences(conn: &Connection) -> Vec<u64> {
    let cids = &conn.peer_cids;
    let spare = cids.spare.map(|spare| spare.sequence);
    std::iter::once(cids.in_use.sequence).chain(spare).collect()
}

pub(super) fn preferred_address(id: &[u8]) -> crate::params::PreferredAddress {
    crate::params::PreferredAddress {
        ipv4: "192.0.2.1:853".parse().unwrap(),
        ipv6: "[2001:db8::1]:853".parse().unwrap(),
        cid: cid(id),
        reset_token: [0x3c; 16],
    }
}
