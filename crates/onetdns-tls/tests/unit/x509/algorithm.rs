use super::*;

#[test]
fn pss_scheme_requires_matching_hash_mgf_and_salt() {
    let algid = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a, 0x30, 0x34, 0xa0, 0x0f,
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
        0xa1, 0x1c, 0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08,
        0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
        0xa2, 0x03, 0x02, 0x01, 0x30,
    ];
    assert_eq!(
        scheme_from_sig_algid(&algid).unwrap(),
        consts::RSA_PSS_RSAE_SHA384
    );

    let mut wrong_salt = algid;
    *wrong_salt.last_mut().unwrap() = 0x20;
    assert_eq!(scheme_from_sig_algid(&wrong_salt).unwrap(), 0);
}

#[test]
/// Otherwise schemes get confused.
fn public_key_algorithm_restricts_signature_schemes() {
    assert!(PublicKeyAlgorithm::Ed25519.allows_signature_scheme(consts::ED25519));
    assert!(!PublicKeyAlgorithm::X25519.allows_signature_scheme(consts::ED25519));
    assert!(!PublicKeyAlgorithm::EcP256.allows_signature_scheme(consts::ECDSA_SECP384R1_SHA384));
    assert!(PublicKeyAlgorithm::RsaPss {
        scheme: consts::RSA_PSS_RSAE_SHA256,
    }
    .allows_signature_scheme(consts::RSA_PSS_RSAE_SHA256));
    assert!(!PublicKeyAlgorithm::RsaPss {
        scheme: consts::RSA_PSS_RSAE_SHA256,
    }
    .allows_signature_scheme(consts::RSA_PKCS1_SHA256));
}

#[test]
fn rsa_public_key_der_is_canonical_and_meets_security_floor() {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        out.extend_from_slice(body);
        out
    }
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

#[test]
/// Bytes left unread would let verifiers read one certificate differently.
fn algorithm_identifiers_leave_nothing_unread() {
    let algid = |oid: &[u8], params: &[u8]| {
        let mut out = vec![der::OID, oid.len() as u8];
        out.extend_from_slice(oid);
        out.extend_from_slice(params);
        out
    };
    let null: &[u8] = &[der::NULL, 0x00];
    let two_nulls: &[u8] = &[der::NULL, 0x00, der::NULL, 0x00];

    let key = |oid: &[u8], params: &[u8]| public_key_algorithm_from_algid(&algid(oid, params));
    assert_eq!(key(OID_ED25519, &[]), Ok(PublicKeyAlgorithm::Ed25519));
    assert!(key(OID_ED25519, null).is_err());
    let p256 = algid(OID_EC_P256, &[]);
    assert_eq!(
        key(OID_EC_PUBLIC_KEY, &p256),
        Ok(PublicKeyAlgorithm::EcP256)
    );
    assert!(key(OID_EC_PUBLIC_KEY, &[p256.as_slice(), null].concat()).is_err());
    assert!(key(OID_EC_PUBLIC_KEY, &algid(OID_ED25519, &[])).is_err());
    assert_eq!(
        key(OID_RSA_ENCRYPTION, &[]),
        Ok(PublicKeyAlgorithm::RsaEncryption)
    );
    assert_eq!(
        key(OID_RSA_ENCRYPTION, null),
        Ok(PublicKeyAlgorithm::RsaEncryption)
    );
    assert!(key(OID_RSA_ENCRYPTION, two_nulls).is_err());

    let scheme = |oid: &[u8], params: &[u8]| scheme_from_sig_algid(&algid(oid, params));
    assert_eq!(scheme(OID_ED25519, &[]), Ok(consts::ED25519));
    assert!(scheme(OID_ED25519, null).is_err());
    assert_eq!(scheme(OID_SHA256_RSA, &[]), Ok(consts::RSA_PKCS1_SHA256));
    assert_eq!(scheme(OID_SHA256_RSA, null), Ok(consts::RSA_PKCS1_SHA256));
    assert!(scheme(OID_SHA256_RSA, two_nulls).is_err());
    // A scheme this side cannot verify still has to be whole DER.
    let unknown = [0x2a, 0x03, 0x04];
    assert_eq!(scheme(&unknown, two_nulls), Ok(0));
    assert!(scheme(&unknown, &[der::NULL]).is_err());
}
