//! Handshakes in memory, and connections, hellos and streams the tests of several modules share.

use std::io::{Cursor, Read, Write};
use std::sync::Arc;

use crate::aead::RecordCrypto;
use crate::config::{ClientConfig, ServerConfig};
use crate::conn::io::{parse_exact_handshake, plain_data, record_crypto, RecordLayer};
use crate::conn::tls12::Tls12;
use crate::conn::{Tls13Traffic, TlsConnection, TlsHandshake};
use crate::engine::{Outcome, Secret};
use crate::handshake::{HandshakeMsg, HandshakeReader, HandshakeType};
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::record::{ContentType, RecordReader, TlsRecord, HEADER_LEN};
use crate::sys::random_32;
use crate::testing::record;
use crate::tls12;
use crate::TlsError;

/// What `test_tls13_connection` protects both directions with.
fn test_secret() -> Secret {
    Secret {
        suite: TLS_AES_128_GCM_SHA256,
        secret: vec![0x42; 32],
    }
}

pub(super) fn test_peer_crypto() -> RecordCrypto {
    record_crypto(&test_secret()).unwrap()
}

/// A client's.
pub(super) fn test_tls13_connection() -> TlsConnection {
    let layer = || RecordLayer::Tls13(test_peer_crypto());
    let traffic = Tls13Traffic {
        read: test_secret(),
        write: test_secret(),
        write_updates: 0,
    };
    TlsConnection::new(true, layer(), layer(), Some(traffic), Outcome::default())
}

pub(super) fn encrypted_records(records: &[(ContentType, &[u8])]) -> Cursor<Vec<u8>> {
    let mut crypto = RecordLayer::Tls13(test_peer_crypto());
    let mut wire = Vec::new();
    for &(content_type, plaintext) in records {
        crypto
            .seal_into(content_type, plaintext, &mut wire)
            .unwrap();
    }
    Cursor::new(wire)
}

#[derive(Debug, PartialEq)]
pub(super) struct OwnedRecord {
    pub(super) content_type: ContentType,
    pub(super) fragment: Vec<u8>,
}

impl OwnedRecord {
    pub(super) fn new(content_type: ContentType, fragment: Vec<u8>) -> Self {
        Self {
            content_type,
            fragment,
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        record(self.content_type, &self.fragment)
    }
}

/// `wire` ends with a whole record.
pub(super) fn records(wire: &[u8]) -> Vec<OwnedRecord> {
    let mut wire = wire.to_vec();
    let mut rest = wire.as_mut_slice();
    let mut records = Vec::new();
    while !rest.is_empty() {
        let (record, used) = TlsRecord::parse(rest).unwrap().unwrap();
        let fragment = record.fragment.to_vec();
        records.push(OwnedRecord::new(record.content_type, fragment));
        rest = &mut rest[used..];
    }
    records
}

type Step = dyn FnMut(TlsRecord<'_>, &mut Vec<u8>) -> Result<Option<TlsConnection>, TlsError>;

/// One side of a handshake in memory.
pub(super) struct Party {
    step: Box<Step>,
    pub(super) sent: Vec<u8>,
    /// How much of what the peer sent this side took.
    taken: usize,
    result: Option<Result<TlsConnection, TlsError>>,
}

impl Party {
    fn new(sent: Vec<u8>, step: Box<Step>) -> Self {
        Self {
            step,
            sent,
            taken: 0,
            result: None,
        }
    }

    pub(super) fn client(cfg: ClientConfig) -> Self {
        let mut sent = Vec::new();
        let mut handshake = TlsHandshake::client(cfg, &mut sent).unwrap();
        Self::new(
            sent,
            Box::new(move |record, out| handshake.read(record, out)),
        )
    }

    pub(super) fn server(cfg: ServerConfig) -> Self {
        let mut handshake = TlsHandshake::server(Arc::new(cfg)).unwrap();
        Self::new(
            Vec::new(),
            Box::new(move |record, out| handshake.read(record, out)),
        )
    }

    /// A client that offers TLS 1.2 alone, which `TlsHandshake` never does.
    pub(super) fn tls12_client(cfg: ClientConfig) -> Self {
        let hello = tls12_only_hello(&cfg);
        let sent = hello.to_handshake();
        let wire = record(ContentType::Handshake, &sent.encode());
        let mut offer = Some((cfg, hello, sent));
        let mut handshake = None;
        let mut write = None;
        Self::new(
            wire,
            Box::new(move |record, out| {
                if let Some((cfg, hello, sent)) = offer.take() {
                    let mut reader = HandshakeReader::new();
                    if let Some(data) = plain_data(record, false)? {
                        reader.feed(data)?;
                    }
                    let message = reader.next_message(&[HandshakeType::ServerHello])?.unwrap();
                    let reply = ServerHello::from_handshake(&message)?;
                    let mut tls12 = Tls12::client(cfg, &hello, &sent, &reply, &message, reader)?;
                    tls12.advance(&mut write, out)?;
                    handshake = Some(tls12);
                    return Ok(None);
                }
                if !handshake.as_mut().unwrap().read(record, &mut write, out)? {
                    return Ok(None);
                }
                let handshake: Tls12 = handshake.take().unwrap();
                handshake.into_connection(write.take().unwrap()).map(Some)
            }),
        )
    }

    /// Reads on in what the peer sent until this side is done, and tells whether any was left.
    pub(super) fn take(&mut self, peer: &[u8]) -> bool {
        let before = self.taken;
        let mut unread = RecordReader::new();
        unread.feed(&peer[before..]);
        while self.result.is_none() {
            let Some(record) = unread.next_record().unwrap() else {
                break;
            };
            self.taken += HEADER_LEN + record.fragment.len();
            self.result = (self.step)(record, &mut self.sent).transpose();
        }
        self.taken > before
    }

    /// What `peer` sent that this side left once it was done.
    pub(super) fn unread(&self, peer: &Self) -> Cursor<Vec<u8>> {
        Cursor::new(peer.sent[self.taken..].to_vec())
    }

    pub(super) fn error(&self) -> Option<TlsError> {
        self.result.as_ref()?.as_ref().err().cloned()
    }

    pub(super) fn connection(self) -> TlsConnection {
        self.result
            .expect("핸드셰이크가 끝나지 않았습니다")
            .unwrap()
    }
}

/// Runs both sides until neither has more to read.
pub(super) fn converse(mut client: Party, mut server: Party) -> (Party, Party) {
    while server.take(&client.sent) | client.take(&server.sent) {}
    (client, server)
}

/// Both ends of a handshake that succeeds, once a message has gone each way.
pub(super) fn talk(client: Party, server: Party) -> (TlsConnection, TlsConnection) {
    let (client, server) = converse(client, server);
    let mut to_client = client.unread(&server);
    let mut to_server = server.unread(&client);
    let (mut client, mut server) = (client.connection(), server.connection());
    client.write_app(to_server.get_mut(), b"ping").unwrap();
    assert_eq!(server.read_app(&mut to_server), Ok(b"ping".to_vec()));
    server.write_app(to_client.get_mut(), b"pong").unwrap();
    assert_eq!(client.read_app(&mut to_client), Ok(b"pong".to_vec()));
    (client, server)
}

fn tls12_only_hello(cfg: &ClientConfig) -> ClientHello {
    let mut extensions = vec![
        Extension::supported_groups(&tls12::supported_groups()),
        Extension::signature_algorithms(&[
            ECDSA_SECP256R1_SHA256,
            RSA_PSS_RSAE_SHA256,
            RSA_PKCS1_SHA256,
        ]),
        Extension::server_name(&cfg.server_name),
        tls12::ext_extended_master_secret(),
        tls12::ext_ec_point_formats(),
        tls12::ext_renegotiation_info(),
    ];
    if !cfg.alpn.is_empty() {
        let protocols: Vec<&[u8]> = cfg.alpn.iter().map(Vec::as_slice).collect();
        extensions.push(Extension::alpn(&protocols));
    }
    ClientHello {
        legacy_version: TLS12,
        random: random_32(),
        session_id: random_32().to_vec(),
        cipher_suites: tls12::client_suites().to_vec(),
        compression_methods: vec![0],
        extensions,
    }
}

/// The hello `client` opened with.
pub(super) fn first_hello(client: &Party) -> ClientHello {
    let message = &records(&client.sent)[0].fragment;
    ClientHello::from_handshake(&parse_exact_handshake(message).unwrap()).unwrap()
}

/// What a server sends on `hello`, and why it stopped if it did.
pub(super) fn answer(cfg: &ServerConfig, hello: &ClientHello) -> (Vec<u8>, Option<TlsError>) {
    let mut server = Party::server(cfg.clone());
    let hello = hello.to_handshake().encode();
    server.take(&record(ContentType::Handshake, &hello));
    let error = server.error();
    (server.sent, error)
}

/// The ServerHello that answers `hello`, or the HelloRetryRequest, which has the same format.
pub(super) fn first_server_hello(cfg: &ServerConfig, hello: &ClientHello) -> Option<ServerHello> {
    let (sent, error) = answer(cfg, hello);
    if error.is_some() {
        return None;
    }
    let (message, _) = HandshakeMsg::parse(&records(&sent)[0].fragment).unwrap()?;
    Some(ServerHello::from_handshake(&message).unwrap())
}

pub(super) fn valid_tls12_hellos() -> (ClientConfig, ClientHello, ServerHello) {
    let cfg = ClientConfig {
        server_name: "dns.example".to_string(),
        alpn: vec![b"dot".to_vec()],
        ..Default::default()
    };
    let ch = ClientHello {
        legacy_version: TLS12,
        random: [1; 32],
        session_id: vec![2; 32],
        cipher_suites: tls12::client_suites().to_vec(),
        compression_methods: vec![0],
        extensions: vec![
            Extension::signature_algorithms(&[ECDSA_SECP256R1_SHA256]),
            tls12::ext_extended_master_secret(),
            tls12::ext_renegotiation_info(),
            tls12::ext_ec_point_formats(),
            Extension::alpn(&[b"dot"]),
        ],
    };
    let sh = ServerHello {
        legacy_version: TLS12,
        random: [3; 32],
        session_id_echo: Vec::new(),
        cipher_suite: tls12::suites::ECDHE_ECDSA_AES128_GCM_SHA256,
        extensions: vec![
            tls12::ext_extended_master_secret(),
            tls12::ext_renegotiation_info(),
            tls12::ext_ec_point_formats(),
            Extension::alpn(&[b"dot"]),
        ],
    };
    (cfg, ch, sh)
}

pub(super) struct NoIo;

impl Read for NoIo {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("빈 버퍼 읽기가 하위 스트림에 도달했습니다")
    }
}

impl Write for NoIo {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        panic!("빈 버퍼 쓰기가 하위 스트림에 도달했습니다")
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
