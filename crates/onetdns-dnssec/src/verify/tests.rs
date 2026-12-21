use super::*;
use ed25519_dalek::{Signer, SigningKey};
use onetdns_proto::{RData, RecordType};

use crate::testing::{a_record, dnskey_rec, p256_key, sign, test_key};
use crate::{validate_dnskey_set, validate_rrset};

#[test]
fn signed_data_matches_rfc4034_layout() {
    let rrset = vec![a_record("example.com", 7200, [192, 0, 2, 1])];
    let rrsig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 2,
        original_ttl: 3600,
        expiration: 0x5A00_0000,
        inception: 0x5900_0000,
        key_tag: 0x1234,
        signer: Name::from_str("example.com").unwrap(),
        signature: vec![],
    };

    let name = [&[7u8][..], b"example", &[3][..], b"com", &[0][..]].concat();
    let mut expected = Vec::new();
    expected.extend_from_slice(&[0, 1]);
    expected.push(15);
    expected.push(2);
    expected.extend_from_slice(&3600u32.to_be_bytes());
    expected.extend_from_slice(&0x5A00_0000u32.to_be_bytes());
    expected.extend_from_slice(&0x5900_0000u32.to_be_bytes());
    expected.extend_from_slice(&[0x12, 0x34]);
    expected.extend_from_slice(&name);
    expected.extend_from_slice(&name);
    expected.extend_from_slice(&[0, 1]);
    expected.extend_from_slice(&[0, 1]);
    expected.extend_from_slice(&3600u32.to_be_bytes());
    expected.extend_from_slice(&[0, 4]);
    expected.extend_from_slice(&[192, 0, 2, 1]);

    assert_eq!(signed_data(&rrsig, &rrset), expected);
}

#[test]
fn rrset_canonical_ordering_is_stable() {
    let rrsig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 2,
        original_ttl: 300,
        expiration: 1,
        inception: 0,
        key_tag: 0,
        signer: Name::from_str("e.com").unwrap(),
        signature: vec![],
    };
    let a = a_record("e.com", 300, [1, 1, 1, 1]);
    let b = a_record("e.com", 300, [2, 2, 2, 2]);
    let asc = signed_data(&rrsig, &[a.clone(), b.clone()]);
    let desc = signed_data(&rrsig, &[b, a]);
    assert_eq!(asc, desc, "정렬로 순서 독립적");
}

#[test]
fn ed25519_roundtrip_verifies_and_tamper_fails() {
    let (sk, key) = test_key();
    let rrset = vec![a_record("host.example.", 3600, [10, 0, 0, 1])];
    let mut rrsig = Rrsig {
        type_covered: 1,
        algorithm: 15,
        labels: 2,
        original_ttl: 3600,
        expiration: 0x7FFF_FFFF,
        inception: 0,
        key_tag: key.key_tag(),
        signer: Name::from_str("example.").unwrap(),
        signature: vec![],
    };

    let sig = sk.sign(&signed_data(&rrsig, &rrset));
    rrsig.signature = sig.to_bytes().to_vec();

    assert_eq!(verify_rrsig(&rrset, &rrsig, &key), Ok(()));

    let tampered = vec![a_record("host.example.", 3600, [10, 0, 0, 2])];
    assert_eq!(
        verify_rrsig(&tampered, &rrsig, &key),
        Err(DnssecError::BadSignature)
    );

    let (_, other) = {
        let sk2 = SigningKey::from_bytes(&[9u8; 32]);
        (
            sk2.clone(),
            Dnskey {
                flags: 257,
                protocol: 3,
                algorithm: 15,
                public_key: sk2.verifying_key().to_bytes().to_vec(),
            },
        )
    };
    assert_eq!(
        verify_rrsig(&rrset, &rrsig, &other),
        Err(DnssecError::BadSignature)
    );
}

#[test]
fn ecdsa_p256_roundtrip_verifies_and_tamper_fails() {
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    let sk = SigningKey::from_slice(&[0x42u8; 32]).unwrap();
    let point = sk.verifying_key().to_sec1_point(false);
    let key = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 13,
        public_key: point.as_bytes()[1..].to_vec(),
    };
    let rrset = vec![a_record("host.example.", 3600, [10, 0, 0, 1])];
    let mut rrsig = Rrsig {
        type_covered: 1,
        algorithm: 13,
        labels: 2,
        original_ttl: 3600,
        expiration: 0x7FFF_FFFF,
        inception: 0,
        key_tag: key.key_tag(),
        signer: Name::from_str("example.").unwrap(),
        signature: vec![],
    };
    let sig: Signature = sk.sign(&signed_data(&rrsig, &rrset));
    rrsig.signature = sig.to_bytes().to_vec();

    assert_eq!(verify_rrsig(&rrset, &rrsig, &key), Ok(()));
    let tampered = vec![a_record("host.example.", 3600, [10, 0, 0, 2])];
    assert_eq!(
        verify_rrsig(&tampered, &rrsig, &key),
        Err(DnssecError::BadSignature)
    );
}

#[test]
fn ecdsa_p384_roundtrip_verifies_and_tamper_fails() {
    use p384::ecdsa::{signature::Signer, Signature, SigningKey};

    let sk = SigningKey::from_slice(&[0x42u8; 48]).unwrap();
    let point = sk.verifying_key().to_sec1_point(false);
    let key = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 14,
        public_key: point.as_bytes()[1..].to_vec(),
    };
    let rrset = vec![a_record("h.test.", 600, [203, 0, 113, 9])];
    let mut rrsig = Rrsig {
        type_covered: 1,
        algorithm: 14,
        labels: 2,
        original_ttl: 600,
        expiration: 0x7FFF_FFFF,
        inception: 0,
        key_tag: key.key_tag(),
        signer: Name::from_str("test.").unwrap(),
        signature: vec![],
    };
    let sig: Signature = sk.sign(&signed_data(&rrsig, &rrset));
    rrsig.signature = sig.to_bytes().to_vec();

    assert_eq!(verify_rrsig(&rrset, &rrsig, &key), Ok(()));
    let tampered = vec![a_record("h.test.", 600, [203, 0, 113, 10])];
    assert_eq!(
        verify_rrsig(&tampered, &rrsig, &key),
        Err(DnssecError::BadSignature)
    );
}

/// Signs with `rsa::testsign`, which is not constant time and is for tests only.
fn rsa_test_key_pair() -> onetdns_core::rsa::testsign::TestRsaKey {
    let private_der = crate::tsig::b64_decode(include_str!(
        "../../../../testdata/rsa_test_private_key_2048.pk8.b64"
    ))
    .unwrap();
    onetdns_core::rsa::testsign::TestRsaKey::from_pkcs8(&private_der).unwrap()
}

/// An exponent longer than 255 bytes uses 0 and a 16-bit length.
fn rsa_dnskey_public(key: &onetdns_core::rsa::testsign::TestRsaKey) -> Vec<u8> {
    let mut public = Vec::with_capacity(key.e.len() + key.n.len() + 3);
    if key.e.len() < 256 {
        public.push(key.e.len() as u8);
    } else {
        public.push(0);
        public.extend_from_slice(&(key.e.len() as u16).to_be_bytes());
    }
    public.extend_from_slice(&key.e);
    public.extend_from_slice(&key.n);
    public
}

#[test]
fn rfc3110_public_key_parser_rejects_noncanonical_encodings() {
    let public = rsa_dnskey_public(&rsa_test_key_pair());
    let (e, n) = parse_rfc3110(&public).unwrap();
    assert_eq!(e, &[1, 0, 1]);
    assert_eq!(n.len(), 256);

    let mut extended_short_exponent = vec![0, 0, 3, 1, 0, 1];
    extended_short_exponent.extend_from_slice(n);
    assert!(parse_rfc3110(&extended_short_exponent).is_none());

    let mut zero_prefixed_exponent = vec![4, 0, 1, 0, 1];
    zero_prefixed_exponent.extend_from_slice(n);
    assert!(parse_rfc3110(&zero_prefixed_exponent).is_none());

    let mut zero_prefixed_modulus = vec![3, 1, 0, 1, 0];
    zero_prefixed_modulus.extend_from_slice(n);
    assert!(parse_rfc3110(&zero_prefixed_modulus).is_none());

    let mut even_exponent = vec![1, 2];
    even_exponent.extend_from_slice(n);
    assert!(parse_rfc3110(&even_exponent).is_none());

    let mut oversized_exponent = vec![5, 2, 0, 0, 0, 1];
    oversized_exponent.extend_from_slice(n);
    assert!(parse_rfc3110(&oversized_exponent).is_none());

    let mut even_modulus = public.clone();
    *even_modulus.last_mut().unwrap() &= !1;
    assert!(parse_rfc3110(&even_modulus).is_none());
    assert!(parse_rfc3110(&[]).is_none());
    assert!(parse_rfc3110(&[0, 1]).is_none());
}

#[test]
/// org, nl and other zones still sign with 1024-bit ZSKs.
fn a_1024_bit_modulus_is_the_smallest_accepted() {
    let key = |modulus_bytes: usize| {
        let mut key = vec![3, 1, 0, 1];
        key.extend_from_slice(&vec![0x81; modulus_bytes]);
        key
    };
    assert!(parse_rfc3110(&key(1024 / 8)).is_some());
    assert!(parse_rfc3110(&key(1024 / 8 - 1)).is_none());
}

#[test]
fn rsa_sha256_and_sha512_roundtrip() {
    let private_key = rsa_test_key_pair();
    let pk = rsa_dnskey_public(&private_key);

    let rrset = vec![a_record("rsa.example.", 3600, [192, 0, 2, 7])];

    let key8 = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 8,
        public_key: pk.clone(),
    };
    let mut sig8 = Rrsig {
        type_covered: 1,
        algorithm: 8,
        labels: 2,
        original_ttl: 3600,
        expiration: 0x7FFF_FFFF,
        inception: 0,
        key_tag: key8.key_tag(),
        signer: Name::from_str("example.").unwrap(),
        signature: vec![],
    };
    sig8.signature = private_key.sign_pkcs1(
        onetdns_core::rsa::RsaHash::Sha256,
        &signed_data(&sig8, &rrset),
    );
    assert_eq!(verify_rrsig(&rrset, &sig8, &key8), Ok(()));
    let tampered = vec![a_record("rsa.example.", 3600, [192, 0, 2, 8])];
    assert_eq!(
        verify_rrsig(&tampered, &sig8, &key8),
        Err(DnssecError::BadSignature)
    );

    let key10 = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 10,
        public_key: pk,
    };
    let mut sig10 = Rrsig {
        algorithm: 10,
        key_tag: key10.key_tag(),
        ..sig8.clone()
    };
    sig10.signature = vec![];
    sig10.signature = private_key.sign_pkcs1(
        onetdns_core::rsa::RsaHash::Sha512,
        &signed_data(&sig10, &rrset),
    );
    assert_eq!(verify_rrsig(&rrset, &sig10, &key10), Ok(()));
}

#[test]
fn unsupported_algorithm_reported() {
    let key = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 3,
        public_key: vec![0; 64],
    };
    let rrsig = Rrsig {
        type_covered: 1,
        algorithm: 3,
        labels: 1,
        original_ttl: 60,
        expiration: 1,
        inception: 0,
        key_tag: 0,
        signer: Name::from_str("x.").unwrap(),
        signature: vec![0; 128],
    };
    let rrset = vec![a_record("x.", 60, [1, 2, 3, 4])];
    assert_eq!(
        verify_rrsig(&rrset, &rrsig, &key),
        Err(DnssecError::Unsupported(3))
    );
}

#[test]
fn legacy_rsa_sha1_algorithms_are_unsupported() {
    let pk = rsa_dnskey_public(&rsa_test_key_pair());
    let rrset = vec![a_record("rsa-sha1.example.", 3600, [192, 0, 2, 9])];
    for alg in [5, 7] {
        let key = Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: alg,
            public_key: pk.clone(),
        };
        let sig = Rrsig {
            type_covered: 1,
            algorithm: alg,
            labels: 2,
            original_ttl: 3600,
            expiration: 0x7FFF_FFFF,
            inception: 0,
            key_tag: key.key_tag(),
            signer: Name::from_str("example.").unwrap(),
            signature: vec![0; 256],
        };
        assert_eq!(
            verify_rrsig(&rrset, &sig, &key),
            Err(DnssecError::Unsupported(alg)),
            "legacy algorithm {alg}"
        );
    }
}

#[test]
fn ds_supported_matches_verifier_algorithms() {
    let ds = |alg: u8| Ds {
        key_tag: 0,
        algorithm: alg,
        digest_type: 2,
        digest: vec![0; 32],
    };
    for alg in [5u8, 7] {
        assert!(
            !ds_is_supported(&ds(alg)),
            "algo {alg}는 verifier 미구현이라 미지원(→Insecure)이어야 한다"
        );
    }
    for alg in [8u8, 10, 13, 14, 15, 18] {
        assert!(ds_is_supported(&ds(alg)), "algo {alg}는 지원되어야 한다");
    }
}

#[test]
fn ml_dsa_44_example_from_the_draft_verifies() {
    let mut fixture = include_str!("../../../../testdata/mldsa44_dnssec_example.b64").lines();
    let mut next = || crate::tsig::b64_decode(fixture.next().unwrap()).unwrap();
    let (public_key, signature) = (next(), next());
    let owner = Name::from_str("example.com.").unwrap();
    let key = Dnskey {
        flags: 257,
        protocol: 3,
        algorithm: 18,
        public_key,
    };
    assert_eq!(key.key_tag(), 59829);
    let digest = "812cb1a22af04380e2f72d91c06c14eb1a918cf30037a8a9c67497e9264b4bfa";
    let ds = Ds {
        key_tag: 59829,
        algorithm: 18,
        digest_type: 2,
        digest: onetdns_core::from_hex(digest).unwrap(),
    };
    assert_eq!(verify_ds(&ds, &key, &owner), Ok(()));

    let rrset = vec![Record::new(
        owner.clone(),
        3600,
        RData::Mx {
            preference: 10,
            exchange: Name::from_str("mail.example.com.").unwrap(),
        },
    )];
    let mut rrsig = Rrsig {
        type_covered: 15,
        algorithm: 18,
        labels: 2,
        original_ttl: 3600,
        expiration: 1440021600,
        inception: 1438207200,
        key_tag: 59829,
        signer: owner,
        signature,
    };
    assert_eq!(verify_rrsig(&rrset, &rrsig, &key), Ok(()));
    rrsig.signature[100] ^= 1;
    assert_eq!(
        verify_rrsig(&rrset, &rrsig, &key),
        Err(DnssecError::BadSignature)
    );
}

#[test]
fn ds_digest_matches_and_tamper_fails() {
    let (_, key) = test_key();
    let owner = Name::from_str("example.com").unwrap();

    let mut input = Vec::new();
    owner.push_canonical_key(&mut input);
    input.extend_from_slice(&key.rdata_bytes());
    let good_digest = digest(2, &input).unwrap();
    let ds = Ds {
        key_tag: key.key_tag(),
        algorithm: 15,
        digest_type: 2,
        digest: good_digest.clone(),
    };
    assert_eq!(verify_ds(&ds, &key, &owner), Ok(()));

    let mut bad = ds.clone();
    bad.digest[0] ^= 0xFF;
    assert_eq!(verify_ds(&bad, &key, &owner), Err(DnssecError::BadDigest));

    let mut wrong_tag = ds.clone();
    wrong_tag.key_tag ^= 0x1;
    assert_eq!(
        verify_ds(&wrong_tag, &key, &owner),
        Err(DnssecError::Invalid)
    );
}

#[test]
fn validation_rejects_structurally_invalid_rrsets_and_keys() {
    let (sk, key) = p256_key(42);
    let valid = a_record("host.example", 3600, [192, 0, 2, 1]);

    let mixed_owner = vec![
        valid.clone(),
        a_record("other.example", 3600, [192, 0, 2, 2]),
    ];
    let mixed_sig = sign(&sk, &key, "example", RecordType::A.0, &mixed_owner);
    assert_eq!(
        verify_rrsig(&mixed_owner, &mixed_sig, &key),
        Err(DnssecError::Invalid)
    );

    let wrong_type_sig = sign(&sk, &key, "example", RecordType::AAAA.0, &[valid.clone()]);
    assert_eq!(
        verify_rrsig(&[valid.clone()], &wrong_type_sig, &key),
        Err(DnssecError::Invalid)
    );

    let outside_sig = sign(&sk, &key, "outside", RecordType::A.0, &[valid.clone()]);
    assert_eq!(
        verify_rrsig(&[valid.clone()], &outside_sig, &key),
        Err(DnssecError::Invalid)
    );

    let mut excessive_labels = sign(&sk, &key, "example", RecordType::A.0, &[valid.clone()]);
    excessive_labels.labels = 3;
    assert_eq!(
        verify_rrsig(&[valid.clone()], &excessive_labels, &key),
        Err(DnssecError::Invalid)
    );

    let mut wrong_protocol = key.clone();
    wrong_protocol.protocol = 2;
    let mut not_zone_key = key.clone();
    not_zone_key.flags &= !0x0100;
    let mut revoked = key.clone();
    revoked.flags |= 0x0080;
    for unusable in [wrong_protocol, not_zone_key, revoked] {
        let sig = sign(&sk, &unusable, "example", RecordType::A.0, &[valid.clone()]);
        assert!(validate_rrset(&[valid.clone()], &[sig], &[unusable], 1).is_err());
    }

    let zone = Name::from_str("example").unwrap();
    let misplaced = dnskey_rec("other.example", &key);
    let misplaced_sig = sign(
        &sk,
        &key,
        "other.example",
        RecordType::DNSKEY.0,
        &[misplaced.clone()],
    );
    let ds = Ds::from_dnskey(&key, &zone, 2).unwrap();
    assert_eq!(
        validate_dnskey_set(&[misplaced], &[misplaced_sig], &[ds], &zone, 1),
        Err(DnssecError::Invalid)
    );
}

#[test]
fn rrsig_time_window() {
    let sig = Rrsig {
        type_covered: 1,
        algorithm: 13,
        labels: 1,
        original_ttl: 60,
        expiration: 2000,
        inception: 1000,
        key_tag: 0,
        signer: Name::from_str("x.").unwrap(),
        signature: vec![],
    };
    assert!(rrsig_time_valid(&sig, 1500));
    assert!(rrsig_time_valid(&sig, 1000));
    assert!(rrsig_time_valid(&sig, 2000));
    assert!(!rrsig_time_valid(&sig, 999));
    assert!(!rrsig_time_valid(&sig, 2001));

    assert!(
        rrsig_time_valid_accepting(&sig, 2001, true),
        "accept_expired: 만료 서명 허용"
    );
    assert!(
        !rrsig_time_valid_accepting(&sig, 2001, false),
        "기본: 만료 거부"
    );
    assert!(
        !rrsig_time_valid_accepting(&sig, 999, true),
        "accept_expired여도 미도래는 거부"
    );
}

#[test]
/// org, nl and other zones still sign with 1024-bit ZSKs; a 2048-bit floor would make them all
/// bogus.
fn rfc3110_accepts_the_1024_bit_keys_real_zones_still_use() {
    // Exponent 65537 and an odd modulus with a nonzero first byte.
    let key_with_modulus_bytes = |bytes: usize| {
        let mut raw = vec![3u8, 1, 0, 1];
        raw.extend(std::iter::repeat_n(0xabu8, bytes - 1));
        raw.push(0x8d);
        raw
    };

    for bytes in [128usize, 192, 256, 384, 512] {
        let raw = key_with_modulus_bytes(bytes);
        let (e, n) =
            parse_rfc3110(&raw).unwrap_or_else(|| panic!("{}비트 키를 읽지 못했습니다", bytes * 8));
        assert_eq!(e, [1, 0, 1]);
        assert_eq!(n.len(), bytes);
    }

    // Below 1024 bits is still rejected, so this test fails if the length check is removed.
    for bytes in [64usize, 96, 127] {
        assert!(
            parse_rfc3110(&key_with_modulus_bytes(bytes)).is_none(),
            "{}비트 키를 받아들였습니다",
            bytes * 8
        );
    }
}
