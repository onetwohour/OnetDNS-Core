//! A test client, ML-DSA certificates, AEAD output and handshake flights the tests of several
//! modules share.

use onetdns_core::ml_dsa::ParameterSet;

use crate::aead::Aead;
use crate::config::{ClientConfig, InsecureVerifier};
use crate::handshake::HandshakeMsg;

/// The messages of a flight, which holds whole handshake messages only.
pub(crate) fn handshake_messages(mut flight: &[u8]) -> Vec<HandshakeMsg> {
    let mut messages = Vec::new();
    while let Some((message, used)) = HandshakeMsg::parse(flight).unwrap() {
        messages.push(message);
        flight = &flight[used..];
    }
    assert!(flight.is_empty(), "끝에 온전하지 않은 메시지가 남았습니다");
    messages
}

/// What the AEAD crates' own allocating interface makes, to check the in-place sealing against.
pub(crate) fn library_seal(
    aead: Aead,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    msg: &[u8],
) -> Vec<u8> {
    use aes_gcm::aead::{Aead as _, KeyInit, Payload};
    let (nonce, payload) = (aes_gcm::Nonce::from_slice(nonce), Payload { msg, aad });
    match aead {
        Aead::Aes128Gcm => aes_gcm::Aes128Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(nonce, payload),
        Aead::Aes256Gcm => aes_gcm::Aes256Gcm::new_from_slice(key)
            .unwrap()
            .encrypt(nonce, payload),
        Aead::ChaCha20Poly1305 => chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
            .unwrap()
            .encrypt(nonce, payload),
    }
    .unwrap()
}

pub(crate) fn insecure_test_client(server_name: &str) -> ClientConfig {
    ClientConfig {
        server_name: server_name.to_string(),
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        ..Default::default()
    }
}

pub(crate) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// `private_key` is the encoded RFC 9881 private key choice.
pub(crate) fn ml_dsa_pkcs8<P: ParameterSet>(private_key: &[u8]) -> Vec<u8> {
    use crate::der::{INTEGER, OCTET_STRING, OID, SEQUENCE};
    let algorithm = der_tlv(SEQUENCE, &der_tlv(OID, P::OID));
    let content = [
        der_tlv(INTEGER, &[0]),
        algorithm,
        der_tlv(OCTET_STRING, private_key),
    ];
    der_tlv(SEQUENCE, &content.concat())
}

/// A certificate for `name` and its key in the seed form. `issuer` is the issuing CA's seed and
/// name; `None` makes it self-signed.
pub(crate) fn ml_dsa_cert<P: ParameterSet>(
    seed: [u8; 32],
    name: &str,
    ca: bool,
    issuer: Option<([u8; 32], &str)>,
) -> (Vec<u8>, Vec<u8>) {
    use crate::der::{BIT_STRING, BOOLEAN, INTEGER, OCTET_STRING, OID, SEQUENCE, SET};
    use onetdns_core::ml_dsa::SigningKey;
    let key = SigningKey::<P>::from_seed(&seed);
    let algorithm = der_tlv(SEQUENCE, &der_tlv(OID, P::OID));
    let dn = |name: &str| {
        let cn = [
            der_tlv(OID, &[0x55, 0x04, 0x03]),
            der_tlv(0x0c, name.as_bytes()),
        ];
        der_tlv(SEQUENCE, &der_tlv(SET, &der_tlv(SEQUENCE, &cn.concat())))
    };
    let bits = |bytes: &[u8]| der_tlv(BIT_STRING, &[&[0], bytes].concat());
    let (issuer_seed, issuer_name) = issuer.unwrap_or((seed, name));
    let san = [
        der_tlv(OID, &[0x55, 0x1d, 0x11]),
        der_tlv(
            OCTET_STRING,
            &der_tlv(SEQUENCE, &der_tlv(0x82, name.as_bytes())),
        ),
    ];
    let mut extensions = der_tlv(SEQUENCE, &san.concat());
    if ca {
        let basic_constraints = [
            der_tlv(OID, &[0x55, 0x1d, 0x13]),
            der_tlv(BOOLEAN, &[0xff]),
            der_tlv(OCTET_STRING, &der_tlv(SEQUENCE, &der_tlv(BOOLEAN, &[0xff]))),
        ];
        extensions.extend(der_tlv(SEQUENCE, &basic_constraints.concat()));
    }
    let tbs = [
        der_tlv(0xa0, &der_tlv(INTEGER, &[2])),
        der_tlv(INTEGER, &[1]),
        algorithm.clone(),
        dn(issuer_name),
        der_tlv(
            SEQUENCE,
            &[
                der_tlv(0x17, b"250101000000Z"),
                der_tlv(0x17, b"491231235959Z"),
            ]
            .concat(),
        ),
        dn(name),
        der_tlv(
            SEQUENCE,
            &[algorithm.clone(), bits(key.public_key())].concat(),
        ),
        der_tlv(0xa3, &der_tlv(SEQUENCE, &extensions)),
    ];
    let tbs = der_tlv(SEQUENCE, &tbs.concat());
    let signature = SigningKey::<P>::from_seed(&issuer_seed).sign(&tbs);
    let cert = der_tlv(SEQUENCE, &[tbs, algorithm, bits(&signature)].concat());
    (cert, ml_dsa_pkcs8::<P>(&der_tlv(0x80, &seed)))
}
