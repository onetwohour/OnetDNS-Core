//! RFC 9180 base mode, with the one suite Oblivious DoH requires.

use zeroize::Zeroizing;

use crate::aead::{aead_open, Aead, AeadKey};
use crate::kdf::{Hash, Kdf};

pub const KEM_ID: u16 = 0x0020;
pub const KDF_ID: u16 = 0x0001;
pub const AEAD_ID: u16 = 0x0001;

pub const N_ENC: usize = 32;
pub const N_PK: usize = 32;
pub const N_SK: usize = 32;
pub const N_K: usize = 16;
const N_N: usize = 12;
pub const N_H: usize = Hash::Sha256.len();
pub const N_T: usize = 16;

const MODE_BASE: u8 = 0x00;

const KEM_SUITE: [u8; 5] = {
    let kem = KEM_ID.to_be_bytes();
    [b'K', b'E', b'M', kem[0], kem[1]]
};

const HPKE_SUITE: [u8; 10] = {
    let (kem, kdf, aead) = (
        KEM_ID.to_be_bytes(),
        KDF_ID.to_be_bytes(),
        AEAD_ID.to_be_bytes(),
    );
    [
        b'H', b'P', b'K', b'E', kem[0], kem[1], kdf[0], kdf[1], aead[0], aead[1],
    ]
};

/// LabeledExtract("", "psk_id_hash", "") under `HPKE_SUITE`.
const PSK_ID_HASH: [u8; N_H] = [
    0x72, 0x56, 0x11, 0xc9, 0xd9, 0x8c, 0x07, 0xc0, 0x3f, 0x60, 0x09, 0x5c, 0xd3, 0x2d, 0x40, 0x0d,
    0x83, 0x47, 0xd4, 0x5e, 0xd6, 0x70, 0x97, 0xbb, 0xad, 0x50, 0xfc, 0x56, 0xda, 0x74, 0x2d, 0x07,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpkeError {
    InvalidKey,
    Open,
    MessageLimit,
}

impl std::fmt::Display for HpkeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HpkeError::InvalidKey => "invalid HPKE public key",
            HpkeError::Open => "HPKE message authentication failed",
            HpkeError::MessageLimit => "HPKE context sequence number exhausted",
        })
    }
}

impl std::error::Error for HpkeError {}

pub struct PrivateKey {
    secret: x25519_dalek::StaticSecret,
}

impl PrivateKey {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; N_SK]);
        onetdns_core::rng::fill_random(&mut *bytes);
        Self::from_bytes(&bytes)
    }

    pub fn derive(ikm: &[u8]) -> Self {
        let kdf = labeled_extract(&KEM_SUITE, b"", b"dkp_prk", ikm);
        Self::from_bytes(&labeled_expand(&KEM_SUITE, &kdf, b"sk", b""))
    }

    pub fn from_bytes(bytes: &[u8; N_SK]) -> Self {
        Self {
            secret: x25519_dalek::StaticSecret::from(*bytes),
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; N_SK]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    pub fn public_key(&self) -> [u8; N_PK] {
        x25519_dalek::PublicKey::from(&self.secret).to_bytes()
    }

    /// A low-order point would fix the shared secret.
    fn dh(&self, peer: &[u8; N_PK]) -> Result<Zeroizing<[u8; 32]>, HpkeError> {
        let peer = x25519_dalek::PublicKey::from(*peer);
        let shared = self.secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(HpkeError::InvalidKey);
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }
}

pub fn setup_sender(
    pk_r: &[u8; N_PK],
    info: &[u8],
) -> Result<([u8; N_ENC], SenderContext), HpkeError> {
    setup_sender_with(pk_r, info, &PrivateKey::generate())
}

fn setup_sender_with(
    pk_r: &[u8; N_PK],
    info: &[u8],
    sk_e: &PrivateKey,
) -> Result<([u8; N_ENC], SenderContext), HpkeError> {
    let dh = sk_e.dh(pk_r)?;
    let enc = sk_e.public_key();
    let shared = extract_and_expand(&dh, &enc, pk_r);
    Ok((enc, SenderContext(KeySchedule::new(&shared, info))))
}

pub fn setup_receiver(
    enc: &[u8; N_ENC],
    sk_r: &PrivateKey,
    info: &[u8],
) -> Result<ReceiverContext, HpkeError> {
    let dh = sk_r.dh(enc)?;
    let shared = extract_and_expand(&dh, enc, &sk_r.public_key());
    Ok(ReceiverContext(KeySchedule::new(&shared, info)))
}

/// Apart from `ReceiverContext`: one that did both would reuse the sender's nonces.
pub struct SenderContext(KeySchedule);

impl SenderContext {
    pub fn seal(&mut self, aad: &[u8], message: &mut [u8]) -> Result<[u8; N_T], HpkeError> {
        let nonce = self.0.nonce();
        let next = self.0.seq.checked_add(1).ok_or(HpkeError::MessageLimit)?;
        let tag = seal(&self.0.key, &nonce, aad, message);
        self.0.seq = next;
        Ok(tag)
    }

    pub fn export<const N: usize>(&self, context: &[u8]) -> Zeroizing<[u8; N]> {
        self.0.export(context)
    }
}

/// A failed open does not advance the sequence.
pub struct ReceiverContext(KeySchedule);

impl ReceiverContext {
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let nonce = self.0.nonce();
        let next = self.0.seq.checked_add(1).ok_or(HpkeError::MessageLimit)?;
        let plaintext = open(&self.0.key, &nonce, aad, ciphertext)?;
        self.0.seq = next;
        Ok(plaintext)
    }

    pub fn export<const N: usize>(&self, context: &[u8]) -> Zeroizing<[u8; N]> {
        self.0.export(context)
    }
}

struct KeySchedule {
    key: Zeroizing<[u8; N_K]>,
    base_nonce: Zeroizing<[u8; N_N]>,
    exporter_secret: Zeroizing<[u8; N_H]>,
    seq: u64,
}

impl KeySchedule {
    fn new(shared_secret: &[u8; 32], info: &[u8]) -> Self {
        let mut context = [MODE_BASE; 1 + 2 * N_H];
        let (psk_id_hash, info_hash) = context[1..].split_at_mut(N_H);
        psk_id_hash.copy_from_slice(&PSK_ID_HASH);
        let info = [LABEL_PREFIX, &HPKE_SUITE, b"info_hash", info];
        info_hash.copy_from_slice(&Kdf::extract(Hash::Sha256, b"", &info).0);

        let kdf = labeled_extract(&HPKE_SUITE, shared_secret, b"secret", b"");
        KeySchedule {
            key: labeled_expand(&HPKE_SUITE, &kdf, b"key", &context),
            base_nonce: labeled_expand(&HPKE_SUITE, &kdf, b"base_nonce", &context),
            exporter_secret: labeled_expand(&HPKE_SUITE, &kdf, b"exp", &context),
            seq: 0,
        }
    }

    fn nonce(&self) -> [u8; N_N] {
        let mut nonce = *self.base_nonce;
        for (byte, seq) in nonce[N_N - 8..].iter_mut().zip(self.seq.to_be_bytes()) {
            *byte ^= seq;
        }
        nonce
    }

    fn export<const N: usize>(&self, context: &[u8]) -> Zeroizing<[u8; N]> {
        let kdf = Kdf::new(Hash::Sha256, &*self.exporter_secret);
        labeled_expand(&HPKE_SUITE, &kdf, b"sec", context)
    }
}

pub struct MessageKey {
    key: Zeroizing<[u8; N_K]>,
    nonce: [u8; N_N],
}

impl MessageKey {
    pub fn derive(salt: &[u8], secret: &[u8], key_label: &[u8], nonce_label: &[u8]) -> Self {
        let (_, kdf) = Kdf::extract(Hash::Sha256, salt, &[secret]);
        let mut derived = Self {
            key: Zeroizing::new([0; N_K]),
            nonce: [0; N_N],
        };
        kdf.expand(&[key_label], &mut *derived.key);
        kdf.expand(&[nonce_label], &mut derived.nonce);
        derived
    }

    pub fn seal(self, aad: &[u8], message: &mut [u8]) -> [u8; N_T] {
        seal(&self.key, &self.nonce, aad, message)
    }

    pub fn open(self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        open(&self.key, &self.nonce, aad, ciphertext)
    }
}

/// `nonce` must never repeat under one key.
fn seal(key: &[u8; N_K], nonce: &[u8; N_N], aad: &[u8], message: &mut [u8]) -> [u8; N_T] {
    AeadKey::new(Aead::Aes128Gcm, key)
        .and_then(|key| key.seal_detached(nonce, aad, message))
        .expect("Cipher key length must match the algorithm")
}

fn open(
    key: &[u8; N_K],
    nonce: &[u8; N_N],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    aead_open(Aead::Aes128Gcm, key, nonce, aad, ciphertext).map_err(|_| HpkeError::Open)
}

fn extract_and_expand(dh: &[u8; 32], enc: &[u8; N_ENC], pk_r: &[u8; N_PK]) -> Zeroizing<[u8; 32]> {
    let kdf = labeled_extract(&KEM_SUITE, b"", b"eae_prk", dh);
    let kem_context = [*enc, *pk_r];
    labeled_expand(
        &KEM_SUITE,
        &kdf,
        b"shared_secret",
        kem_context.as_flattened(),
    )
}

const LABEL_PREFIX: &[u8] = b"HPKE-v1";

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Kdf {
    Kdf::extract(Hash::Sha256, salt, &[LABEL_PREFIX, suite, label, ikm]).1
}

fn labeled_expand<const N: usize>(
    suite: &[u8],
    kdf: &Kdf,
    label: &[u8],
    info: &[u8],
) -> Zeroizing<[u8; N]> {
    const { assert!(N <= 255 * N_H) };
    let length = (N as u16).to_be_bytes();
    let mut out = Zeroizing::new([0; N]);
    kdf.expand(&[&length, LABEL_PREFIX, suite, label, info], &mut *out);
    out
}

#[cfg(test)]
#[path = "../tests/unit/hpke.rs"]
mod tests;
