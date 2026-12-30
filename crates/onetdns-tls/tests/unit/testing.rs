//! Configurations, certificates, AEAD output, records and handshake flights the tests of several
//! modules share.

use onetdns_core::ml_dsa::ParameterSet;
use onetdns_core::rsa::RsaHash;

use crate::aead::Aead;
use crate::config::{ClientConfig, InsecureVerifier, ServerConfig};
use crate::handshake::HandshakeMsg;
use crate::msg::{consts, Extension};
use crate::record::{header, ContentType};
use crate::TlsError;

thread_local! {
    pub(crate) static SIGNATURE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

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

/// Puts `with` in the place of the extension of its type.
pub(crate) fn replace_extension(extensions: &mut [Extension], with: Extension) {
    let at = extensions
        .iter()
        .position(|extension| extension.ext_type == with.ext_type);
    extensions[at.unwrap()] = with;
}

pub(crate) fn record(content_type: ContentType, fragment: &[u8]) -> Vec<u8> {
    [&header(content_type, fragment.len())[..], fragment].concat()
}

/// The record `seal` makes of `plaintext`, which lies behind `prefix` bytes of room for it. What
/// the buffer holds before that is left alone.
pub(crate) fn appended(
    prefix: usize,
    plaintext: &[u8],
    seal: impl FnOnce(usize, &mut Vec<u8>) -> Result<(), TlsError>,
) -> Result<Vec<u8>, TlsError> {
    let mut out = [&[0xee; 3][..], &vec![0; prefix], plaintext].concat();
    seal(3, &mut out)?;
    let sealed = out.split_off(3);
    assert_eq!(out, [0xee; 3]);
    Ok(sealed)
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

pub(crate) fn self_signed_server(name: &str) -> ServerConfig {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    ServerConfig::from_pkcs8(ck.cert.der().to_vec(), &ck.key_pair.serialize_der()).unwrap()
}

/// A CA, the leaf it issued for `name`, and the key of the leaf. The CA is called after the leaf.
pub(crate) fn issued_certificate(name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, format!("{name} CA"));
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .signed_by(&key, &ca, &ca_key)
        .unwrap();
    (ca.der().to_vec(), leaf.der().to_vec(), key.serialize_der())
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

/// A self-signed certificate from the testdata RSA key, and the key. RSA PKCS#1 signatures need an
/// RSA key: with an EC key the key-type check rejects first and the scheme check goes untested.
pub(crate) fn rsa_certificate(
    name: &str,
) -> (
    Vec<u8>,
    std::sync::Arc<onetdns_core::rsa::testsign::TestRsaKey>,
) {
    use onetdns_core::rsa::testsign::TestRsaKey;
    use std::sync::Arc;

    /// The RSA key rcgen signs the certificate with.
    struct Remote(Arc<TestRsaKey>, Vec<u8>);
    impl rcgen::RemoteKeyPair for Remote {
        fn public_key(&self) -> &[u8] {
            &self.1
        }
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            Ok(self.0.sign_pkcs1(RsaHash::Sha256, message))
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_RSA_SHA256
        }
    }

    let private = crate::trust::base64_decode(include_bytes!(
        "../../../../testdata/rsa_test_private_key_2048.pk8.b64"
    ))
    .unwrap();
    let key = Arc::new(TestRsaKey::from_pkcs8(&private).unwrap());
    let public = key.public_key_der();
    let key_pair = rcgen::KeyPair::from_remote(Box::new(Remote(Arc::clone(&key), public))).unwrap();
    let certificate = rcgen::CertificateParams::new(vec![name.to_string()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap();
    (certificate.der().to_vec(), key)
}

/// Signs with that RSA key under the given scheme.
pub(crate) fn rsa_signer(
    key: std::sync::Arc<onetdns_core::rsa::testsign::TestRsaKey>,
    scheme: u16,
) -> std::sync::Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync> {
    let (hash, pss) = match scheme {
        consts::RSA_PKCS1_SHA256 => (RsaHash::Sha256, false),
        consts::RSA_PSS_RSAE_SHA256 => (RsaHash::Sha256, true),
        consts::RSA_PSS_RSAE_SHA384 => (RsaHash::Sha384, true),
        consts::RSA_PSS_RSAE_SHA512 => (RsaHash::Sha512, true),
        other => panic!("Not an RSA signature scheme: {other:#06x}"),
    };
    std::sync::Arc::new(move |content: &[u8]| {
        if pss {
            key.sign_pss(hash, content, &vec![0x5a; hash.digest_len()])
        } else {
            key.sign_pkcs1(hash, content)
        }
    })
}
