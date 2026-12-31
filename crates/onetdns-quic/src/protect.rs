use std::ops::Deref;

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128Enc, Aes256Enc};
use onetdns_tls::aead::{aead_for_suite, Aead, AeadKey, TAG_LEN};
use onetdns_tls::keyschedule::{hkdf_expand_label_into, suite_params, Hash};
use zeroize::{Zeroize, Zeroizing};

/// AES-256-GCM and ChaCha20-Poly1305.
const MAX_KEY_LEN: usize = 32;

const MAX_SECRET_LEN: usize = Hash::Sha384.len();

pub struct TrafficSecret {
    bytes: Zeroizing<[u8; MAX_SECRET_LEN]>,
    len: u8,
}

impl TrafficSecret {
    pub(crate) fn new(secret: &[u8]) -> Self {
        let mut bytes = Zeroizing::new([0; MAX_SECRET_LEN]);
        bytes[..secret.len()].copy_from_slice(secret);
        Self {
            bytes,
            len: secret.len() as u8,
        }
    }
}

impl Deref for TrafficSecret {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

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

    pub fn keys(self, secret: &[u8]) -> PacketKeys {
        let mut header = Zeroizing::new([0u8; MAX_KEY_LEN]);
        let header = &mut header[..self.key_len];
        self.expand(secret, "quic hp", header);
        PacketKeys {
            packet: self.packet_key(secret),
            header: HeaderKey::new(self.aead, header),
        }
    }

    /// A key update keeps the header protection key.
    pub fn packet_key(self, secret: &[u8]) -> PacketKey {
        let mut key = Zeroizing::new([0u8; MAX_KEY_LEN]);
        let key = &mut key[..self.key_len];
        let mut iv = Zeroizing::new([0u8; 12]);
        self.expand(secret, "quic key", key);
        self.expand(secret, "quic iv", &mut iv[..]);
        PacketKey::new(self.aead, key, &iv[..])
    }

    pub fn next_secret(self, secret: &[u8]) -> TrafficSecret {
        let mut next = TrafficSecret::new(secret);
        self.expand(secret, "quic ku", &mut next.bytes[..secret.len()]);
        next
    }

    /// RFC 9001. ChaCha20-Poly1305's limit is above the 2^62 packet numbers.
    pub fn confidentiality_limit(self) -> u64 {
        match self.aead {
            Aead::Aes128Gcm | Aead::Aes256Gcm => 1 << 23,
            Aead::ChaCha20Poly1305 => u64::MAX,
        }
    }

    /// RFC 9001.
    pub fn integrity_limit(self) -> u64 {
        match self.aead {
            Aead::Aes128Gcm | Aead::Aes256Gcm => 1 << 52,
            Aead::ChaCha20Poly1305 => 1 << 36,
        }
    }
}

pub struct PacketKeys {
    pub(crate) packet: PacketKey,
    header: HeaderKey,
}

impl PacketKeys {
    /// RFC 9001 samples from 4 past the number's start, whatever its length.
    pub(crate) fn header_mask(&self, packet: &[u8], pn_offset: usize) -> Option<HeaderMask> {
        let sample = packet.get(pn_offset + 4..pn_offset + 20)?;
        Some(HeaderMask(self.header.mask(sample.try_into().ok()?)))
    }
}

/// An XOR, so applying it again removes it.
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

    pub(crate) fn remove(&self, packet: &mut [u8], pn_offset: usize) -> usize {
        let pn_len = usize::from((packet[0] ^ self.first_byte(packet[0])) & 0x03) + 1;
        self.apply(packet, pn_offset, pn_len);
        pn_len
    }

    /// The header form bit is never masked.
    fn first_byte(&self, first: u8) -> u8 {
        self.0[0] & if first & 0x80 != 0 { 0x0f } else { 0x1f }
    }
}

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
    fn new(aead: Aead, key: &[u8], iv: &[u8]) -> Self {
        Self {
            key: AeadKey::new(aead, key).expect("Packet key length must match the AEAD"),
            iv: iv.try_into().expect("Packet IV must be 12 bytes"),
        }
    }

    /// Unique only because packet numbers never repeat under one key.
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (byte, pn_byte) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
            *byte ^= pn_byte;
        }
        nonce
    }

    pub(crate) fn seal(&self, pn: u64, header: &[u8], payload: &mut [u8]) -> [u8; TAG_LEN] {
        self.key
            .seal_detached(&self.nonce(pn), header, payload)
            .expect("A packet is far below the AEAD message limit")
    }

    pub(crate) fn open(&self, pn: u64, header: &[u8], sealed: &mut [u8]) -> Option<usize> {
        self.key.open_in_place(&self.nonce(pn), header, sealed).ok()
    }
}

enum HeaderKey {
    Aes128(Zeroizing<[u8; 16]>),
    Aes256(Zeroizing<[u8; 32]>),
    ChaCha20(Zeroizing<[u8; 32]>),
}

impl HeaderKey {
    fn new(aead: Aead, key: &[u8]) -> Self {
        match aead {
            Aead::Aes128Gcm => key.try_into().map(|key| Self::Aes128(Zeroizing::new(key))),
            Aead::Aes256Gcm => key.try_into().map(|key| Self::Aes256(Zeroizing::new(key))),
            Aead::ChaCha20Poly1305 => key
                .try_into()
                .map(|key| Self::ChaCha20(Zeroizing::new(key))),
        }
        .expect("Header protection key length must match the AEAD")
    }

    fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let mut mask = [0u8; 5];
        let mut block = GenericArray::from(*sample);
        match self {
            Self::Aes128(key) => Aes128Enc::new((&**key).into()).encrypt_block(&mut block),
            Self::Aes256(key) => Aes256Enc::new((&**key).into()).encrypt_block(&mut block),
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
}

#[cfg(test)]
#[path = "../tests/unit/protect.rs"]
mod tests;
