use super::*;

use crate::cert::certificate_verify_content;
use crate::der::tlv;

#[test]
fn ed25519_certificate_verify() {
    use ed25519_dalek::{Signer, SigningKey};
    let sk = SigningKey::from_bytes(&[3u8; 32]);
    let content = certificate_verify_content(&[0x55; 32], true);
    let sig = sk.sign(&content).to_bytes().to_vec();
    let pk = sk.verifying_key().to_bytes().to_vec();
    assert_eq!(
        verify_signature(consts::ED25519, &pk, &content, &sig),
        Ok(())
    );

    let bad = certificate_verify_content(&[0x66; 32], true);
    assert!(verify_signature(consts::ED25519, &pk, &bad, &sig).is_err());
}

#[test]
fn ecdsa_p256_certificate_verify() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    let sk = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
    let content = certificate_verify_content(&[0x77; 32], true);
    let sig: Signature = sk.sign(&content);
    let sig_der = sig.to_der().as_bytes().to_vec();
    let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    assert_eq!(
        verify_signature(consts::ECDSA_SECP256R1_SHA256, &pk, &content, &sig_der),
        Ok(())
    );
    let mut bad_sig = sig_der.clone();
    let n = bad_sig.len();
    bad_sig[n - 1] ^= 0xFF;
    assert!(verify_signature(consts::ECDSA_SECP256R1_SHA256, &pk, &content, &bad_sig).is_err());
}

#[test]
fn ecdsa_p384_certificate_verify() {
    use p384::ecdsa::{signature::Signer, Signature, SigningKey};
    let sk = SigningKey::from_slice(&[0x37u8; 48]).unwrap();
    let content = certificate_verify_content(&[0x88; 48], true);
    let sig: Signature = sk.sign(&content);
    let sig_der = sig.to_der().as_bytes().to_vec();
    let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    assert_eq!(pk.len(), 97);
    assert_eq!(
        verify_signature(consts::ECDSA_SECP384R1_SHA384, &pk, &content, &sig_der),
        Ok(())
    );
    let mut bad = sig_der.clone();
    let n = bad.len();
    bad[n - 1] ^= 0xFF;
    assert!(verify_signature(consts::ECDSA_SECP384R1_SHA384, &pk, &content, &bad).is_err());
}

#[test]
fn unknown_scheme_rejected() {
    assert!(matches!(
        verify_signature(0, &[1, 2, 3], b"x", &[4, 5, 6]),
        Err(TlsError::UnsupportedSig(0))
    ));
}

#[test]
fn rsa_certificate_verify_all_current_schemes() {
    use onetdns_core::rsa::testsign::TestRsaKey;

    let private_der = onetdns_core::from_base64(include_bytes!(
        "../../../../testdata/rsa_test_private_key_2048.pk8.b64"
    ))
    .unwrap();
    let key = TestRsaKey::from_pkcs8(&private_der).unwrap();
    let pk_der = key.public_key_der();
    let content = certificate_verify_content(&[0x99; 32], true);
    let cases = [
        (consts::RSA_PSS_RSAE_SHA256, RsaHash::Sha256, true),
        (consts::RSA_PSS_RSAE_SHA384, RsaHash::Sha384, true),
        (consts::RSA_PSS_RSAE_SHA512, RsaHash::Sha512, true),
        (consts::RSA_PKCS1_SHA256, RsaHash::Sha256, false),
        (consts::RSA_PKCS1_SHA384, RsaHash::Sha384, false),
        (consts::RSA_PKCS1_SHA512, RsaHash::Sha512, false),
    ];
    for (scheme, hash, pss) in cases {
        let mut signature = if pss {
            let salt: Vec<u8> = (0..hash.digest_len() as u8).map(|i| i ^ 0x5a).collect();
            key.sign_pss(hash, &content, &salt)
        } else {
            key.sign_pkcs1(hash, &content)
        };
        assert_eq!(
            verify_signature(scheme, &pk_der, &content, &signature),
            Ok(()),
            "scheme {scheme:#06x}"
        );
        signature[0] ^= 0xff;
        assert!(
            verify_signature(scheme, &pk_der, &content, &signature).is_err(),
            "scheme {scheme:#06x} tamper"
        );
    }
}

#[test]
fn rsa_public_key_der_is_canonical_and_meets_security_floor() {
    fn key(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        let mut body = tlv(der::INTEGER, modulus);
        body.extend_from_slice(&tlv(der::INTEGER, exponent));
        tlv(der::SEQUENCE, &body)
    }

    let mut modulus = vec![0u8; 257];
    modulus[1] = 0x80;
    modulus[256] = 1;
    let valid = key(&modulus, &[1, 0, 1]);
    let (n, e) = rsa_public_key_components(&valid).unwrap();
    assert_eq!(n.len(), 256);
    assert_eq!(e, &[1, 0, 1]);

    let mut trailing = valid.clone();
    trailing.push(0);
    assert!(rsa_public_key_components(&trailing).is_err());

    let mut short_modulus = vec![0x7f; 256];
    short_modulus[255] = 1;
    assert!(rsa_public_key_components(&key(&short_modulus, &[1, 0, 1])).is_err());

    let mut even_modulus = modulus.clone();
    even_modulus[256] = 2;
    assert!(rsa_public_key_components(&key(&even_modulus, &[1, 0, 1])).is_err());
    assert!(rsa_public_key_components(&key(&modulus, &[3])).is_ok());
    assert!(rsa_public_key_components(&key(&modulus, &[1])).is_err());
    assert!(rsa_public_key_components(&key(&modulus, &[0, 1, 0, 1])).is_err());

    let mut negative_modulus = modulus[1..].to_vec();
    negative_modulus[0] = 0x80;
    assert!(rsa_public_key_components(&key(&negative_modulus, &[1, 0, 1])).is_err());
}
