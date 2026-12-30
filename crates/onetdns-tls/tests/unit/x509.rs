use super::*;
use crate::msg::consts;

#[test]
/// A scheme that does not fit the key is the peer's fault, not the certificate's, and a wrong
/// signature is decrypt_error. Mixing them sends the peer the wrong alert.
fn tls_signature_failures_name_their_cause() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use p256::pkcs8::DecodePrivateKey;

    let ck = rcgen::generate_simple_self_signed(vec!["dns.example".to_string()]).unwrap();
    let mut cert = X509::parse(ck.cert.der().as_ref()).unwrap();
    let key =
        SigningKey::from(p256::SecretKey::from_pkcs8_der(&ck.key_pair.serialize_der()).unwrap());
    let signature: Signature = key.sign(b"content");
    let signature = signature.to_der().as_bytes().to_vec();

    assert_eq!(
        cert.verify_tls_signature(consts::ECDSA_SECP256R1_SHA256, b"content", &signature),
        Ok(())
    );
    assert_eq!(
        cert.verify_tls_signature(consts::ECDSA_SECP256R1_SHA256, b"tampered", &signature),
        Err(TlsError::BadSignature)
    );
    assert_eq!(
        cert.verify_tls_signature(consts::RSA_PSS_RSAE_SHA256, b"content", &signature),
        Err(TlsError::IllegalParameter)
    );
    cert.public_key_algorithm = PublicKeyAlgorithm::RsaPss {
        scheme: consts::RSA_PSS_RSAE_SHA256,
    };
    assert_eq!(
        cert.verify_tls_signature(consts::RSA_PSS_RSAE_SHA256, b"content", &signature),
        Err(TlsError::UnsupportedCertificate)
    );
}

#[test]
fn parse_real_cert_and_verify_self_signed() {
    let ck = rcgen::generate_simple_self_signed(vec![
        "dns.example.com".to_string(),
        "*.test.example".to_string(),
    ])
    .unwrap();
    let der = ck.cert.der();
    let cert = X509::parse(der.as_ref()).expect("X.509 파싱");

    assert!(cert.matches_hostname("dns.example.com"));
    assert!(cert.matches_hostname("a.test.example"));
    assert!(!cert.matches_hostname("test.example"));
    assert!(!cert.matches_hostname("evil.com"));

    assert_eq!(cert.sig_scheme, consts::ECDSA_SECP256R1_SHA256);

    assert_eq!(cert.public_key.len(), 65);
    assert_eq!(cert.public_key_algorithm, PublicKeyAlgorithm::EcP256);
    assert_eq!(cert.verify_self_signed(), Ok(()));

    assert!(cert.valid_at(cert.not_before));
    assert!(cert.valid_at(cert.not_after));
    assert!(!cert.valid_at(cert.not_before - 1));
    assert!(!cert.valid_at(cert.not_after + 1));

    let mut bad = cert.clone();
    let last = bad.tbs_raw.len() - 1;
    bad.tbs_raw[last] ^= 0xFF;
    assert!(bad.verify_self_signed().is_err());
}
