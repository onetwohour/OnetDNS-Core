use super::*;

fn hex(text: &str) -> Vec<u8> {
    onetdns_core::from_hex(text).unwrap()
}

#[test]
fn sha256_matches_rfc_5869() {
    let salt = hex("000102030405060708090a0b0c");
    let (key, kdf) = Kdf::extract(Hash::Sha256, &salt, &[&[0x0b; 20], &[], &[0x0b; 2]]);
    assert_eq!(
        key[..],
        hex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    for kdf in [kdf, Kdf::new(Hash::Sha256, &key)] {
        let mut out = [0; 42];
        kdf.expand(&[&hex("f0f1f2f3f4"), &hex("f5f6f7f8f9")], &mut out);
        assert_eq!(
            out[..],
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )
        );
    }
}

/// RFC 5869 has no vectors for SHA-384; these come from Python's hashlib.
#[test]
fn sha384_matches_hashlib() {
    let (key, kdf) = Kdf::extract(Hash::Sha384, b"salt", &[b"in", b"put"]);
    assert_eq!(
        key[..],
        hex(
            "f2aaa2ca9f403f6bab002bb297eee0c6280f22a6bd9bf5bb8490125c0504c668\
             22f78b10cd6d5757bcd5fcbd48c97e52"
        )
    );
    for kdf in [kdf, Kdf::new(Hash::Sha384, &key)] {
        let mut out = [0; 60];
        kdf.expand(&[b"in", b"fo"], &mut out);
        assert_eq!(
            out[..],
            hex(
                "bcc9cf3bfe49a117d0c0107591c7db2ba8747eccf8fad6e88bf71e8b25bedfd3\
                 a3dbbcbbf332ceef9fbee86312e6c7b03e89e42a4fef9cac6010228d"
            )
        );
    }
}

#[test]
fn a_label_goes_out_with_its_lengths_and_context() {
    let kdf = Kdf::new(Hash::Sha256, &[0xab; 32]);
    let mut labeled = [0; 4];
    kdf.expand_label("key", &[1, 2], &mut labeled);
    assert_eq!(labeled[..], hex("a69ade22"));

    let mut expanded = [0; 4];
    kdf.expand(&[b"\0\x04\x09tls13 key\x02\x01\x02"], &mut expanded);
    assert_eq!(labeled, expanded);
}

#[test]
fn a_mac_signs_its_parts_as_one_message() {
    for (hash, want) in [
        (
            Hash::Sha256,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        ),
        (
            Hash::Sha384,
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
             8e2240ca5e69e2c78b3239ecfab21649",
        ),
    ] {
        let mac = Mac::new(hash, b"Jefe");
        assert_eq!(mac.hash(), hash);
        for message in [
            &[&b"what do ya want for nothing?"[..]][..],
            &[b"what do ya want ", b"", b"for nothing?"],
        ] {
            assert_eq!(mac.sign(message.iter().copied())[..], hex(want));
        }
    }
}

#[test]
fn a_derived_secret_is_as_long_as_the_hash() {
    for hash in [Hash::Sha256, Hash::Sha384] {
        let (key, kdf) = Kdf::extract(hash, b"salt", &[b"input"]);
        let derived = kdf.derive("label", b"context");
        assert_eq!((key.len(), derived.len()), (hash.len(), hash.len()));
        let mut labeled = vec![0; hash.len()];
        kdf.expand_label("label", b"context", &mut labeled);
        assert_eq!(derived[..], labeled);
    }
}
