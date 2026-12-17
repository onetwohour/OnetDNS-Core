//! A test client, ML-DSA-44 certificates, AEAD output, and loopback sockets the tests of several
//! modules share.

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use crate::aead::Aead;
use crate::config::{ClientConfig, InsecureVerifier};

/// Past it, a stalled peer fails the test instead of hanging it: a broken record layer leaves both
/// ends of a handshake waiting on each other.
const TEST_DEADLINE: Duration = Duration::from_secs(10);

pub(crate) fn deadline_connect(addr: SocketAddr) -> TcpStream {
    with_deadline(TcpStream::connect(addr).unwrap())
}

pub(crate) fn deadline_accept(listener: &TcpListener) -> TcpStream {
    with_deadline(listener.accept().unwrap().0)
}

fn with_deadline(stream: TcpStream) -> TcpStream {
    stream.set_read_timeout(Some(TEST_DEADLINE)).unwrap();
    stream.set_write_timeout(Some(TEST_DEADLINE)).unwrap();
    stream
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

/// `private_key` is the encoded ML-DSA-44-PrivateKey choice.
pub(crate) fn ml_dsa_44_pkcs8(private_key: &[u8]) -> Vec<u8> {
    use crate::der::{INTEGER, OCTET_STRING, OID, SEQUENCE};
    let algorithm = der_tlv(SEQUENCE, &der_tlv(OID, crate::x509::OID_ML_DSA_44));
    let content = [
        der_tlv(INTEGER, &[0]),
        algorithm,
        der_tlv(OCTET_STRING, private_key),
    ];
    der_tlv(SEQUENCE, &content.concat())
}

/// A certificate for `name` and its key in the seed form. `issuer` is the issuing CA's seed and
/// name; `None` makes it self-signed.
pub(crate) fn ml_dsa_44_cert(
    seed: [u8; 32],
    name: &str,
    ca: bool,
    issuer: Option<([u8; 32], &str)>,
) -> (Vec<u8>, Vec<u8>) {
    use crate::der::{BIT_STRING, BOOLEAN, INTEGER, OCTET_STRING, OID, SEQUENCE, SET};
    use ml_dsa::{ExpandedSigningKey, MlDsa44};
    let key = ExpandedSigningKey::<MlDsa44>::from_seed(&seed.into());
    let algorithm = der_tlv(SEQUENCE, &der_tlv(OID, crate::x509::OID_ML_DSA_44));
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
            &[algorithm.clone(), bits(&key.verifying_key().encode())].concat(),
        ),
        der_tlv(0xa3, &der_tlv(SEQUENCE, &extensions)),
    ];
    let tbs = der_tlv(SEQUENCE, &tbs.concat());
    let signature = ExpandedSigningKey::<MlDsa44>::from_seed(&issuer_seed.into())
        .sign_deterministic(&tbs, &[])
        .unwrap()
        .encode();
    let cert = der_tlv(SEQUENCE, &[tbs, algorithm, bits(&signature)].concat());
    (cert, ml_dsa_44_pkcs8(&der_tlv(0x80, &seed)))
}
