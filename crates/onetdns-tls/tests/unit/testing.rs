use std::alloc::System;
use std::sync::Arc;

use onetdns_core::ml_dsa::ParameterSet;
use onetdns_core::rsa::RsaHash;
use onetdns_core::test_alloc::Counting;

use crate::aead::Aead;
use crate::config::{ClientConfig, InsecureVerifier, ServerConfig};
use crate::der::tlv;
use crate::handshake::HandshakeMsg;
use crate::identity::{Identity, Key};
use crate::msg::{consts, Extension};
use crate::record::{header, ContentType};
use crate::TlsError;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

thread_local! {
    pub(crate) static SIGNATURE_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn handshake_messages(mut flight: &[u8]) -> Vec<HandshakeMsg> {
    let mut messages = Vec::new();
    while let Some((message, used)) = HandshakeMsg::parse(flight).unwrap() {
        messages.push(message);
        flight = &flight[used..];
    }
    assert!(flight.is_empty(), "끝에 온전하지 않은 메시지가 남았습니다");
    messages
}

pub(crate) fn replace_extension(extensions: &mut [Extension], with: Extension) {
    let at = extensions
        .iter()
        .position(|extension| extension.ext_type == with.ext_type);
    extensions[at.unwrap()] = with;
}

pub(crate) fn record(content_type: ContentType, fragment: &[u8]) -> Vec<u8> {
    [&header(content_type, fragment.len())[..], fragment].concat()
}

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

/// The AEAD crates' own allocating interface.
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
    let chain = vec![ck.cert.der().to_vec()];
    ServerConfig::new(identity(chain, &ck.key_pair.serialize_der()))
}

pub(crate) fn identity(chain: Vec<Vec<u8>>, key: &[u8]) -> Arc<Identity> {
    Arc::new(Identity::from_pkcs8(chain, key).unwrap())
}

pub(crate) fn signing_as(
    certificate: Vec<u8>,
    scheme: u16,
    sign: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static,
) -> Arc<Identity> {
    let key = Key {
        scheme,
        public: Vec::new(),
        sign: Box::new(sign),
        seed: Default::default(),
    };
    Arc::new(Identity::new(vec![certificate], key))
}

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

pub(crate) fn ml_dsa_pkcs8<P: ParameterSet>(private_key: &[u8]) -> Vec<u8> {
    use crate::der::{INTEGER, OCTET_STRING, OID, SEQUENCE};
    let algorithm = tlv(SEQUENCE, &tlv(OID, P::OID));
    let content = [
        tlv(INTEGER, &[0]),
        algorithm,
        tlv(OCTET_STRING, private_key),
    ];
    tlv(SEQUENCE, &content.concat())
}

pub(crate) fn ml_dsa_cert<P: ParameterSet>(
    seed: [u8; 32],
    name: &str,
    ca: bool,
    issuer: Option<([u8; 32], &str)>,
) -> (Vec<u8>, Vec<u8>) {
    use crate::der::{BIT_STRING, BOOLEAN, INTEGER, OCTET_STRING, OID, SEQUENCE, SET};
    use onetdns_core::ml_dsa::SigningKey;
    let key = SigningKey::<P>::from_seed(&seed);
    let algorithm = tlv(SEQUENCE, &tlv(OID, P::OID));
    let dn = |name: &str| {
        let cn = [tlv(OID, &[0x55, 0x04, 0x03]), tlv(0x0c, name.as_bytes())];
        tlv(SEQUENCE, &tlv(SET, &tlv(SEQUENCE, &cn.concat())))
    };
    let bits = |bytes: &[u8]| tlv(BIT_STRING, &[&[0], bytes].concat());
    let (issuer_seed, issuer_name) = issuer.unwrap_or((seed, name));
    let san = [
        tlv(OID, &[0x55, 0x1d, 0x11]),
        tlv(OCTET_STRING, &tlv(SEQUENCE, &tlv(0x82, name.as_bytes()))),
    ];
    let mut extensions = tlv(SEQUENCE, &san.concat());
    if ca {
        let basic_constraints = [
            tlv(OID, &[0x55, 0x1d, 0x13]),
            tlv(BOOLEAN, &[0xff]),
            tlv(OCTET_STRING, &tlv(SEQUENCE, &tlv(BOOLEAN, &[0xff]))),
        ];
        extensions.extend(tlv(SEQUENCE, &basic_constraints.concat()));
    }
    let tbs = [
        tlv(0xa0, &tlv(INTEGER, &[2])),
        tlv(INTEGER, &[1]),
        algorithm.clone(),
        dn(issuer_name),
        tlv(
            SEQUENCE,
            &[tlv(0x17, b"250101000000Z"), tlv(0x17, b"491231235959Z")].concat(),
        ),
        dn(name),
        tlv(
            SEQUENCE,
            &[algorithm.clone(), bits(key.public_key())].concat(),
        ),
        tlv(0xa3, &tlv(SEQUENCE, &extensions)),
    ];
    let tbs = tlv(SEQUENCE, &tbs.concat());
    let signature = SigningKey::<P>::from_seed(&issuer_seed).sign(&tbs);
    let cert = tlv(SEQUENCE, &[tbs, algorithm, bits(&signature)].concat());
    (cert, ml_dsa_pkcs8::<P>(&tlv(0x80, &seed)))
}

/// With an EC key the key-type check would reject before the scheme is tested.
pub(crate) fn rsa_certificate(
    name: &str,
) -> (
    Vec<u8>,
    std::sync::Arc<onetdns_core::rsa::testsign::TestRsaKey>,
) {
    use onetdns_core::rsa::testsign::TestRsaKey;
    use std::sync::Arc;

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

    let private = onetdns_core::from_base64(include_bytes!(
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

pub(crate) fn rsa_signer(
    key: std::sync::Arc<onetdns_core::rsa::testsign::TestRsaKey>,
    scheme: u16,
) -> impl Fn(&[u8]) -> Vec<u8> + Send + Sync {
    let (hash, pss) = match scheme {
        consts::RSA_PKCS1_SHA256 => (RsaHash::Sha256, false),
        consts::RSA_PSS_RSAE_SHA256 => (RsaHash::Sha256, true),
        consts::RSA_PSS_RSAE_SHA384 => (RsaHash::Sha384, true),
        consts::RSA_PSS_RSAE_SHA512 => (RsaHash::Sha512, true),
        other => panic!("Not an RSA signature scheme: {other:#06x}"),
    };
    move |content: &[u8]| {
        if pss {
            key.sign_pss(hash, content, &vec![0x5a; hash.digest_len()])
        } else {
            key.sign_pkcs1(hash, content)
        }
    }
}
