//! Peers, tickets, and flight edits the tests of several modules share.

use std::sync::Arc;

use p256::pkcs8::DecodePrivateKey;

use crate::config::{ClientConfig, ServerConfig};
use crate::engine::{ClientHandshake, Level, SecretPair, ServerHandshake};
use crate::handshake::{HandshakeMsg, HandshakeReader};
use crate::msg::consts::*;
use crate::testing::insecure_test_client;

pub(super) fn make_server_cfg(alpn: Vec<Vec<u8>>) -> ServerConfig {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = ck.cert.der().as_ref().to_vec();
    let key_der = ck.key_pair.serialize_der();
    let signing = p256::ecdsa::SigningKey::from(p256::SecretKey::from_pkcs8_der(&key_der).unwrap());
    ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme: ECDSA_SECP256R1_SHA256,
        sign: Arc::new(move |content| {
            use p256::ecdsa::{signature::Signer, Signature};
            let sig: Signature = signing.sign(content);
            sig.to_der().as_bytes().to_vec()
        }),
        alpn,
        client_ca: None,
        resumption: None,
        key_exchange: Default::default(),
    }
}

pub(super) fn run_handshake(
    server: &mut ServerHandshake,
    client: &mut ClientHandshake,
) -> (Vec<SecretPair>, Vec<SecretPair>, Vec<(Level, Vec<u8>)>) {
    for (lvl, d) in client.take_crypto().drain(..) {
        server.provide(lvl, &d).unwrap();
    }
    let s_secrets = server.take_secrets();
    for (lvl, d) in server.take_crypto().drain(..) {
        client.provide(lvl, &d).unwrap();
    }
    let c_secrets = client.take_secrets();
    for (lvl, d) in client.take_crypto().drain(..) {
        server.provide(lvl, &d).unwrap();
    }

    let post = server.take_crypto();
    (s_secrets, c_secrets, post)
}

pub(super) fn rewrite_messages(data: &[u8], edit: &dyn Fn(&mut HandshakeMsg)) -> Vec<u8> {
    let mut reader = HandshakeReader::new();
    reader.feed(data);
    let mut out = Vec::new();
    while let Some(mut message) = reader.next_message().unwrap() {
        edit(&mut message);
        out.extend_from_slice(&message.encode());
    }
    assert!(!reader.has_pending());
    out
}

pub(super) fn test_client(alpn: &[&[u8]]) -> ClientHandshake {
    let cfg = ClientConfig {
        alpn: alpn.iter().map(|protocol| protocol.to_vec()).collect(),
        ..insecure_test_client("localhost")
    };
    ClientHandshake::new(cfg, b"ctp".to_vec()).unwrap()
}

pub(super) const TEST_TICKET_PSK: [u8; 32] = [0x44; 32];

/// `ticket_suite` is the suite that issued the ticket. With `known` false the ticket is sealed
/// with another key, so the server cannot open it.
pub(super) fn resumable_pair(
    ticket_suite: u16,
    known: bool,
) -> (ServerConfig, crate::session::TlsSession) {
    use crate::config::ServerResumption;
    use crate::session::{ResumptionState, Ticketer};

    let now = onetdns_core::unix_now_ms();
    let age_add = 0x0102_0304;
    let lifetime_secs = 60;
    let max_early_data = 0xffff_ffff;
    let ticketer = Arc::new(Ticketer::from_key([0x5c; 32]));
    let sealing = if known {
        Arc::clone(&ticketer)
    } else {
        Arc::new(Ticketer::from_key([0x5d; 32]))
    };
    let ticket = sealing
        .seal(&ResumptionState {
            server_name: Some("localhost".to_string()),
            suite: ticket_suite,
            psk: TEST_TICKET_PSK.to_vec(),
            alpn: Some(b"doq".to_vec()),
            issued_ms: now,
            age_add,
            lifetime_secs,
            max_early_data,
        })
        .unwrap();
    let server = make_server_cfg(vec![b"doq".to_vec()]).with_resumption(ServerResumption {
        ticketer,
        lifetime_secs,
        max_early_data,
    });
    let session = crate::session::TlsSession {
        server_name: "localhost".to_string(),
        suite: ticket_suite,
        psk: TEST_TICKET_PSK.to_vec(),
        ticket,
        lifetime_secs,
        age_add,
        max_early_data,
        alpn: Some(b"doq".to_vec()),
        server_transport_params: b"stp".to_vec(),
        obtained_at_ms: now,
    };
    (server, session)
}

pub(super) fn resuming_client(
    session: crate::session::TlsSession,
    alpn: &[&[u8]],
) -> ClientHandshake {
    let cfg = ClientConfig {
        alpn: alpn.iter().map(|protocol| protocol.to_vec()).collect(),
        session: Some(session),
        enable_early_data: true,
        ..insecure_test_client("localhost")
    };
    ClientHandshake::new(cfg, b"ctp".to_vec()).unwrap()
}
