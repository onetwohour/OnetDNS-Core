//! Connections, peers, and hellos the tests of several modules share.

use std::io::{Read, Write};

use crate::aead::{Aead, RecordCrypto};
use crate::config::{ClientConfig, ServerConfig};
use crate::conn::client::client_handshake_tls12;
use crate::conn::io::{iv12, HandshakeWrite, PlainHsReader, RecordLayer};
use crate::conn::server::server_handshake;
use crate::conn::{Consecutive, ReadWrite, Tls13Traffic, TlsConnection};
use crate::handshake::{HandshakeMsg, HandshakeReader};
use crate::keyschedule::{traffic_keys, Hash};
use crate::msg::consts::*;
use crate::msg::{ClientHello, Extension, ServerHello};
use crate::record::{ContentType, TlsRecord};
use crate::sys::random_32;
use crate::tls12;
use crate::TlsError;

pub(super) fn test_tls13_connection() -> TlsConnection {
    let secret = vec![0x42; Hash::Sha256.len()];
    let (key, iv) = traffic_keys(Hash::Sha256, &secret, 16);
    TlsConnection {
        read: RecordLayer::Tls13(RecordCrypto::new(
            Aead::Aes128Gcm,
            key.clone(),
            iv12(iv.clone()),
        )),
        write: RecordLayer::Tls13(RecordCrypto::new(Aead::Aes128Gcm, key, iv12(iv))),
        version: TLS13,
        alpn: None,
        client_authenticated: false,
        client_auth_identity: None,
        verified_chain: Vec::new(),
        is_client: true,
        post_handshake: HandshakeReader::new(),
        traffic: Some(Tls13Traffic {
            aead: Aead::Aes128Gcm,
            hash: Hash::Sha256,
            key_len: 16,
            read_secret: secret.clone(),
            write_secret: secret,
            write_updates: 0,
        }),
        resumed: false,
        resumption: None,
        new_sessions: Vec::new(),
        failed: None,
        consecutive: Consecutive::default(),
    }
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

pub(super) fn encrypted_records(records: &[(ContentType, &[u8])]) -> std::io::Cursor<Vec<u8>> {
    let secret = vec![0x42; Hash::Sha256.len()];
    let (key, iv) = traffic_keys(Hash::Sha256, &secret, 16);
    let mut crypto = RecordCrypto::new(Aead::Aes128Gcm, key, iv12(iv));
    let mut wire = Vec::new();
    for &(content_type, plaintext) in records {
        crypto
            .encrypt(content_type, plaintext)
            .unwrap()
            .encode_into(&mut wire);
    }
    std::io::Cursor::new(wire)
}

pub(super) fn test_peer_crypto() -> RecordCrypto {
    let secret = vec![0x42; Hash::Sha256.len()];
    let (key, iv) = traffic_keys(Hash::Sha256, &secret, 16);
    RecordCrypto::new(Aead::Aes128Gcm, key, iv12(iv))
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

pub(super) struct Scripted {
    /// Reaching the end reads as a closed connection.
    pub(super) input: std::io::Cursor<Vec<u8>>,
    pub(super) output: Vec<u8>,
}

impl Read for Scripted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Scripted {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A HelloRetryRequest has the same format, so it counts. The handshake then fails for lack of
/// input, but the first record is already out.
pub(super) fn first_server_hello(cfg: &ServerConfig, client_hello: Vec<u8>) -> Option<ServerHello> {
    let mut stream = Scripted {
        input: std::io::Cursor::new(TlsRecord::new(ContentType::Handshake, client_hello).encode()),
        output: Vec::new(),
    };
    let _ = server_handshake(&mut stream, cfg);
    let (record, _) = TlsRecord::parse(&stream.output).ok()??;
    if record.content_type != ContentType::Handshake {
        return None;
    }
    let (message, _) = HandshakeMsg::parse(&record.fragment).ok()??;
    ServerHello::from_handshake(&message).ok()
}

pub(super) fn withdraw_signature_scheme(hello: &mut ClientHello, scheme: u16) {
    let extension = hello
        .extensions
        .iter_mut()
        .find(|extension| extension.ext_type == EXT_SIGNATURE_ALGORITHMS)
        .expect("서명 방식 확장이 있어야 한다");
    let offered: Vec<u16> = extension
        .as_signature_algorithms()
        .unwrap()
        .into_iter()
        .filter(|offered| *offered != scheme)
        .collect();
    *extension = Extension::signature_algorithms(&offered);
}

pub(super) fn client_handshake_force_tls12(
    s: &mut dyn ReadWrite,
    cfg: &ClientConfig,
) -> Result<TlsConnection, TlsError> {
    let mut exts = vec![
        Extension::supported_groups(&[X25519, SECP256R1]),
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
        let protos: Vec<&[u8]> = cfg.alpn.iter().map(|v| v.as_slice()).collect();
        exts.push(Extension::alpn(&protos));
    }
    let ch = ClientHello {
        legacy_version: TLS12,
        random: random_32(),
        session_id: random_32().to_vec(),
        cipher_suites: tls12::client_suites().to_vec(),
        compression_methods: vec![0],
        extensions: exts,
    };
    HandshakeWrite::Silent.run(s, |s, w| {
        let ch_bytes = ch.to_handshake().encode();
        w.send(s, &ch_bytes)?;
        let mut phr = PlainHsReader::new(true);
        let sh_msg = phr.next(s)?;
        let sh = ServerHello::from_handshake(&sh_msg)?;
        client_handshake_tls12(s, cfg, ch, ch_bytes, sh, sh_msg, phr, w)
    })
}
