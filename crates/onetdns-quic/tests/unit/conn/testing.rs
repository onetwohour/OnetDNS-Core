use std::ops::{Index, IndexMut};
use std::sync::Arc;

use onetdns_tls::engine::{Level, Secret, SecretPair};
use onetdns_tls::kdf::{Derived, HashValue};
use onetdns_tls::msg::consts::TLS_AES_128_GCM_SHA256;
use onetdns_tls::{ClientConfig, Identity, ServerConfig};

use crate::cid::Cid;
use crate::conn::spaces::{SpaceState, Spaces, APP, HANDSHAKE, INITIAL};
use crate::conn::{Connection, QuicError};
use crate::frame::{self, Frame};
use crate::packet::{self, ptype, Header};
use crate::params::TransportParams;
use crate::sizes::{MAX_DATAGRAM, MAX_RETRY_TOKEN};
use crate::testing::{build_retry, parse_frames, protect};

pub(super) fn server_cfg(alpn: Vec<Vec<u8>>) -> Arc<ServerConfig> {
    server_cfg_with_chain(alpn, |_| 1)
}

fn server_cfg_with_chain(
    alpn: Vec<Vec<u8>>,
    certificates: impl FnOnce(usize) -> usize,
) -> Arc<ServerConfig> {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.example".to_string()]).unwrap();
    let certificate = ck.cert.der().to_vec();
    let chain = vec![certificate.clone(); certificates(certificate.len())];
    let identity = Identity::from_pkcs8(chain, &ck.key_pair.serialize_der());
    Arc::new(ServerConfig::new(identity.unwrap()).with_alpn(alpn))
}

pub(crate) fn client_cfg(alpn: Vec<Vec<u8>>) -> ClientConfig {
    ClientConfig {
        server_name: "dns.example".to_string(),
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
    pub(super) fn destination(&self) -> &[u8] {
        &self.peer_cids.in_use.cid
    }

    pub(crate) fn take_datagram(&mut self) -> Option<Vec<u8>> {
        self.hurry_ack();
        self.due_datagram()
    }

    pub(super) fn due_datagram(&mut self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.next_datagram(&mut out).then_some(out)
    }

    pub(crate) fn recv_copy(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.recv_datagram(&mut dg.to_vec())
    }

    pub(crate) fn flush(&mut self) {
        while self.take_datagram().is_some() {}
    }
}

pub(super) fn doq_client() -> Connection {
    Connection::new_client(
        client_cfg(vec![b"doq".to_vec()]),
        b"INITDCID",
        b"CLIENTID",
        TransportParams::server_defaults(),
    )
    .unwrap()
}

pub(super) fn doq_server() -> Connection {
    serving(server_cfg(vec![b"doq".to_vec()]))
}

fn serving(cfg: Arc<ServerConfig>) -> Connection {
    Connection::new_server(cfg, b"SERVERID", TransportParams::server_defaults())
}

pub(super) fn datagrams(sender: &mut Connection) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| sender.take_datagram()).collect()
}

pub(super) fn deliver(datagrams: &[Vec<u8>], receiver: &mut Connection) {
    for datagram in datagrams {
        receiver.recv_copy(datagram).unwrap();
    }
}

pub(super) struct StoppedAtTheLimit {
    pub(super) client: Connection,
    pub(super) server: Connection,
    pub(super) hello: Vec<Vec<u8>>,
    pub(super) flight: Vec<Vec<u8>>,
}

pub(super) fn stopped_at_the_limit() -> StoppedAtTheLimit {
    let mut client = doq_client();
    let hello = datagrams(&mut client);
    let several_times_the_limit = |len| 4 * 3 * hello.len() * MAX_DATAGRAM / len;
    let cfg = server_cfg_with_chain(vec![b"doq".to_vec()], several_times_the_limit);
    let mut server = serving(cfg);
    deliver(&hello, &mut server);
    let flight = datagrams(&mut server);
    assert!(!server.is_address_validated());
    StoppedAtTheLimit {
        client,
        server,
        hello,
        flight,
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

/// With the sender's keys, as a receiver stops reading after CONNECTION_CLOSE.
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

/// The sender never builds frames that break the rules, so raw bytes go in directly.
pub(super) fn forge_packet(sender: &mut Connection, space: usize, payload: &[u8]) -> Vec<u8> {
    forge_packet_with_bits(sender, space, payload, 0)
}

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

pub(super) fn install_application_keys(conn: &mut Connection, secret: &[u8]) {
    let secret = || Secret {
        suite: TLS_AES_128_GCM_SHA256,
        secret: Derived::new(HashValue::new(secret)),
    };
    conn.install_secrets(SecretPair {
        level: Level::Application,
        client: secret(),
        server: secret(),
    });
}

pub(super) fn keyed_server() -> Connection {
    let mut conn = doq_server();
    install_application_keys(&mut conn, &[7; 32]);
    conn.peer_cids.in_use.cid = cid(b"CLIENTID");
    conn.validate_address();
    conn
}

pub(crate) fn established_doq_pair() -> (Connection, Connection) {
    let (mut client, mut server) = (doq_client(), doq_server());
    pump(&mut client, &mut server);
    assert!(client.is_handshake_confirmed() && server.is_handshake_complete());
    (client, server)
}

pub(super) fn deliver_query(client: &mut Connection, server: &mut Connection, stream: u64) {
    client.send_dns_message(stream, b"\x00\x00 QUERY").unwrap();
    deliver(&datagrams(client), server);
    assert_eq!(server.take_stream_requests().len(), 1);
    deliver(&datagrams(server), client);
}

/// 8 bytes, as the peer reads short headers with that length.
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
