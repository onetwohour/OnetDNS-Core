use super::*;
use crate::testing::hex;

fn expanded(suite: Suite, secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    suite.expand(secret, label, &mut out);
    out
}

fn sample(s: &str) -> [u8; 16] {
    hex(s).try_into().unwrap()
}

#[test]
fn aes_gcm_keys_seal_at_most_2_23_packets() {
    let limit = |suite| Suite::from_tls(suite).unwrap().confidentiality_limit();
    assert_eq!(limit(0x1301), 1 << 23);
    assert_eq!(limit(0x1302), 1 << 23);
    assert_eq!(limit(0x1303), u64::MAX);
}

#[test]
fn integrity_limit_follows_the_aead() {
    let limit = |suite| Suite::from_tls(suite).unwrap().integrity_limit();
    assert_eq!(limit(0x1301), 1 << 52);
    assert_eq!(limit(0x1302), 1 << 52);
    assert_eq!(limit(0x1303), 1 << 36);
}

#[test]
fn initial_suite_is_tls_aes_128_gcm_sha256() {
    assert_eq!(Suite::from_tls(0x1301), Some(Suite::INITIAL));
}

#[test]
fn rfc9001_a1_initial_keys() {
    let (client, server) = crate::initial_secrets(&hex("8394c8f03e515708"));
    assert_eq!(
        client[..],
        hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
    );
    assert_eq!(
        server[..],
        hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
    );
    let initial = Suite::INITIAL;
    for (secret, key, iv, hp) in [
        (
            &client,
            "1f369613dd76d5467730efcbe3b1a22d",
            "fa044b2f42a3fd3b46fb255c",
            "9f50449e04a0e810283a1e9933adedd2",
        ),
        (
            &server,
            "cf3a5331653c364c88f0f379b6067e37",
            "0ac1493ca1905853b0bba03e",
            "c206b8d9b9f0f37644430b490eeaa314",
        ),
    ] {
        assert_eq!(expanded(initial, secret, "quic key", 16), hex(key));
        assert_eq!(expanded(initial, secret, "quic iv", 12), hex(iv));
        assert_eq!(expanded(initial, secret, "quic hp", 16), hex(hp));
    }
}

#[test]
/// RFC 9001 has no vectors for SHA-384; these come from an independent HKDF (Python's hashlib).
fn sha384_suite_derives_with_sha384() {
    let suite = Suite::from_tls(0x1302).unwrap();
    let secret: Vec<u8> = (0..48).collect();
    assert_eq!(
        expanded(suite, &secret, "quic key", suite.key_len),
        hex("95c517eea81b6469ff8f27a065fd04c1a27b3023591b93e273a9df5f921d1f68")
    );
    assert_eq!(
        expanded(suite, &secret, "quic iv", 12),
        hex("a8d8316bf5bb0bbfa74cbf17")
    );
    assert_eq!(
        expanded(suite, &secret, "quic hp", suite.key_len),
        hex("307135de335efef95873468a03d3dfa1e38050df7cc6ab7f22fd7aced73b66e5")
    );
    assert_eq!(
        *suite.next_secret(&secret),
        hex("d21f524277390ba96b86484d9c687f850f1e4d1f997033bba06051129179a762a94067d065f3f715e83d65a7bf8c79b9")
    );
}

#[test]
fn rfc9001_a5_next_phase_secret() {
    let suite = Suite::from_tls(0x1303).unwrap();
    let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    assert_eq!(
        *suite.next_secret(&secret),
        hex("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
    );
}

#[test]
fn rfc9001_a2_aes_header_mask() {
    let hp = HeaderKey::new(Aead::Aes128Gcm, &hex("9f50449e04a0e810283a1e9933adedd2"));
    let mask = hp.mask(&sample("d1b1c98dd7689fb8ec11d242b123dc9b"));
    assert_eq!(mask.to_vec(), hex("437b9aec36"));
}

#[test]
fn fips197_aes_blocks() {
    let plain = sample("00112233445566778899aabbccddeeff");
    let aes128 = HeaderKey::new(Aead::Aes128Gcm, &hex("000102030405060708090a0b0c0d0e0f"));
    assert_eq!(aes128.mask(&plain).to_vec(), hex("69c4e0d86a"));
    let aes256 = HeaderKey::new(
        Aead::Aes256Gcm,
        &hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
    );
    assert_eq!(aes256.mask(&plain).to_vec(), hex("8ea2b7ca51"));
}

#[test]
fn rfc9001_a5_chacha20_header_mask() {
    let hp = HeaderKey::new(
        Aead::ChaCha20Poly1305,
        &hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"),
    );
    let mask = hp.mask(&sample("5e5cd55c41f69080575d7999c25a5bfb"));
    assert_eq!(mask.to_vec(), hex("aefefe7d03"));
}

#[test]
/// The nonce carries the packet number and the header is authenticated, so either differing
/// fails the open.
fn sealing_binds_the_packet_number_and_header() {
    for (aead, key) in [
        (Aead::Aes128Gcm, hex("1f369613dd76d5467730efcbe3b1a22d")),
        (
            Aead::ChaCha20Poly1305,
            hex("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"),
        ),
    ] {
        let packet_key = PacketKey::new(aead, &key, &hex("fa044b2f42a3fd3b46fb255c"));
        let (header, plain) = (b"\x42header", b"DNS-over-QUIC payload");
        let mut sealed = plain.to_vec();
        let tag = packet_key.seal(2, header, &mut sealed);
        sealed.extend_from_slice(&tag);

        let mut opened = sealed.clone();
        let len = packet_key.open(2, header, &mut opened).unwrap();
        assert_eq!(&opened[..len], plain);
        assert!(packet_key.open(3, header, &mut sealed.clone()).is_none());
        assert!(packet_key
            .open(2, b"\x42HEADER", &mut sealed.clone())
            .is_none());
    }
}

#[test]
fn header_mask_removes_what_it_applies() {
    let mask = HeaderMask([0xab, 0xcd, 0xef, 0x12, 0x34]);
    let original = [0xc1, 0, 0, 0, 0, 0x00, 0x01];
    let mut packet = original;
    mask.apply(&mut packet, 5, 2);
    assert_ne!(packet, original);
    assert_eq!(mask.remove(&mut packet, 5), 2);
    assert_eq!(packet, original);
}

#[test]
/// Masking more would corrupt the long header packet type.
fn long_header_masks_low_4_bits_only() {
    let mut packet = [0xc3];
    HeaderMask([0xff, 0, 0, 0, 0]).apply(&mut packet, 1, 0);
    assert_eq!(packet[0], 0xc3 ^ 0x0f);
}
