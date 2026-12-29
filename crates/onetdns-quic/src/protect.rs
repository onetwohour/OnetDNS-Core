//! Packet protection: AEAD over the payload, and header protection that masks the packet number and
//! the low bits of the first byte with a separate key. Keys are derived with the hash of the suite
//! TLS negotiated and expanded once, when they are installed.

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use onetdns_tls::aead::{aead_for_suite, Aead, AeadKey, WipedBox, TAG_LEN};
use onetdns_tls::keyschedule::{hkdf_expand_label_into, suite_params, Hash};
use zeroize::{Zeroize, Zeroizing};

/// The keys of AES-256-GCM and ChaCha20-Poly1305; those of AES-128-GCM are shorter.
const MAX_KEY_LEN: usize = 32;

/// A TLS 1.3 suite as QUIC uses it: RFC 9001 seals packets with its AEAD and derives every key with
/// its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suite {
    aead: Aead,
    hash: Hash,
    key_len: usize,
}

impl Suite {
    /// Initial packets use it whatever TLS negotiates.
    pub const INITIAL: Self = Self {
        aead: Aead::Aes128Gcm,
        hash: Hash::Sha256,
        key_len: 16,
    };

    /// None for a suite TLS does not negotiate.
    pub fn from_tls(suite: u16) -> Option<Self> {
        let (hash, key_len) = suite_params(suite)?;
        Some(Self {
            aead: aead_for_suite(suite)?,
            hash,
            key_len,
        })
    }

    fn expand(self, secret: &[u8], label: &str, out: &mut [u8]) {
        hkdf_expand_label_into(self.hash, secret, label, b"", out);
    }

    /// One direction's keys, from its traffic secret.
    pub fn keys(self, secret: &[u8]) -> PacketKeys {
        let mut header = Zeroizing::new([0u8; MAX_KEY_LEN]);
        let header = &mut header[..self.key_len];
        self.expand(secret, "quic hp", header);
        PacketKeys {
            packet: self.packet_key(secret),
            header: HeaderKey::new(self.aead, header),
        }
    }

    /// The AEAD key and IV alone; a key update keeps the header protection key.
    pub fn packet_key(self, secret: &[u8]) -> PacketKey {
        let mut key = Zeroizing::new([0u8; MAX_KEY_LEN]);
        let key = &mut key[..self.key_len];
        let mut iv = Zeroizing::new([0u8; 12]);
        self.expand(secret, "quic key", key);
        self.expand(secret, "quic iv", &mut iv[..]);
        PacketKey::new(self.aead, key, &iv[..])
    }

    /// The secret of the next key phase.
    pub fn next_secret(self, secret: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut next = Zeroizing::new(vec![0; secret.len()]);
        self.expand(secret, "quic ku", &mut next);
        next
    }

    /// How many packets one key may seal (RFC 9001). ChaCha20-Poly1305's limit is above the 2^62
    /// packet numbers, so it never applies.
    pub fn confidentiality_limit(self) -> u64 {
        match self.aead {
            Aead::Aes128Gcm | Aead::Aes256Gcm => 1 << 23,
            Aead::ChaCha20Poly1305 => u64::MAX,
        }
    }

    /// How many received packets may fail authentication over a connection, across all its keys
    /// (RFC 9001).
    pub fn integrity_limit(self) -> u64 {
        match self.aead {
            Aead::Aes128Gcm | Aead::Aes256Gcm => 1 << 52,
            Aead::ChaCha20Poly1305 => 1 << 36,
        }
    }
}

/// One direction's protection at one encryption level.
pub struct PacketKeys {
    /// Replaced by a key update.
    pub(crate) packet: PacketKey,
    header: HeaderKey,
}

impl PacketKeys {
    /// The mask for `packet`, whose packet number starts at `pn_offset`. RFC 9001 samples 16 bytes
    /// from 4 past it whatever the packet number length; None when the packet is too short to hold
    /// them.
    pub(crate) fn header_mask(&self, packet: &[u8], pn_offset: usize) -> Option<HeaderMask> {
        let sample = packet.get(pn_offset + 4..pn_offset + 20)?;
        Some(HeaderMask(self.header.mask(sample.try_into().ok()?)))
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.packet
            .heap_bytes()
            .saturating_add(self.header.heap_bytes())
    }
}

/// Hides the low bits of the first byte, 4 in a long header and 5 in a short one, and the packet
/// number. It is an XOR, so applying it again removes it.
pub(crate) struct HeaderMask([u8; 5]);

impl HeaderMask {
    pub(crate) fn apply(&self, packet: &mut [u8], pn_offset: usize, pn_len: usize) {
        packet[0] ^= self.first_byte(packet[0]);
        for (byte, mask) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&self.0[1..])
        {
            *byte ^= mask;
        }
    }

    /// Removes the mask and returns the packet number length it hid.
    pub(crate) fn remove(&self, packet: &mut [u8], pn_offset: usize) -> usize {
        let pn_len = usize::from((packet[0] ^ self.first_byte(packet[0])) & 0x03) + 1;
        self.apply(packet, pn_offset, pn_len);
        pn_len
    }

    /// The header form bit is never masked, so the masked byte tells which bits are.
    fn first_byte(&self, first: u8) -> u8 {
        self.0[0] & if first & 0x80 != 0 { 0x0f } else { 0x1f }
    }
}

/// The AEAD key and IV of one key phase.
pub struct PacketKey {
    key: AeadKey,
    iv: [u8; 12],
}

impl Drop for PacketKey {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl PacketKey {
    /// Panics when a length does not fit `aead`; the suite sets them all.
    fn new(aead: Aead, key: &[u8], iv: &[u8]) -> Self {
        Self {
            key: AeadKey::new(aead, key).expect("Packet key length must match the AEAD"),
            iv: iv.try_into().expect("Packet IV must be 12 bytes"),
        }
    }

    /// The IV XOR the packet number. The nonce stays unique only because packet numbers never
    /// repeat under one key.
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (byte, pn_byte) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
            *byte ^= pn_byte;
        }
        nonce
    }

    /// Encrypts `payload` in place under `header` and returns the tag.
    pub(crate) fn seal(&self, pn: u64, header: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN] {
        self.key
            .seal_detached(&self.nonce(pn), header, payload)
            .expect("A packet is far below the AEAD message limit")
    }

    /// Opens `sealed`, the payload and its tag, in place under `header`; the plaintext length, or
    /// None when authentication fails.
    pub(crate) fn open(&self, pn: u64, header: &[u8], sealed: &mut [u8]) -> Option<usize> {
        self.key.open_in_place(&self.nonce(pn), header, sealed).ok()
    }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.key.heap_bytes()
    }
}

/// The AES crates keep the expanded key and leave it behind when dropped, so it lives in a
/// `WipedBox`.
enum HeaderKey {
    Aes128(WipedBox<Aes128>),
    Aes256(WipedBox<Aes256>),
    ChaCha20(Zeroizing<[u8; 32]>),
}

impl HeaderKey {
    /// Panics when the key length does not fit `aead`; the suite sets both.
    fn new(aead: Aead, key: &[u8]) -> Self {
        const LENGTH: &str = "Header protection key length must match the AEAD";
        match aead {
            Aead::Aes128Gcm => {
                Self::Aes128(WipedBox::new(Aes128::new_from_slice(key).expect(LENGTH)))
            }
            Aead::Aes256Gcm => {
                Self::Aes256(WipedBox::new(Aes256::new_from_slice(key).expect(LENGTH)))
            }
            Aead::ChaCha20Poly1305 => Self::ChaCha20(Zeroizing::new(key.try_into().expect(LENGTH))),
        }
    }

    fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let mut mask = [0u8; 5];
        let mut block = GenericArray::from(*sample);
        match self {
            Self::Aes128(aes) => aes.encrypt_block(&mut block),
            Self::Aes256(aes) => aes.encrypt_block(&mut block),
            Self::ChaCha20(key) => {
                use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut cipher = chacha20::ChaCha20::new(
                    GenericArray::from_slice(&key[..]),
                    GenericArray::from_slice(&sample[4..]),
                );
                cipher.seek(u64::from(counter) * 64);
                cipher.apply_keystream(&mut mask);
                return mask;
            }
        }
        mask.copy_from_slice(&block[..5]);
        mask
    }

    fn heap_bytes(&self) -> usize {
        match self {
            Self::Aes128(_) => size_of::<Aes128>(),
            Self::Aes256(_) => size_of::<Aes256>(),
            Self::ChaCha20(_) => 0,
        }
    }
}

#[cfg(test)]
mod tests {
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
}
