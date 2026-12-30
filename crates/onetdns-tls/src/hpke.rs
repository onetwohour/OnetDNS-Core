//! HPKE (RFC 9180) base mode with one suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
//! AES-128-GCM, the suite Oblivious DoH requires. Oblivious DoH and Oblivious HTTP also seal their
//! responses with the suite's KDF and AEAD directly, so those are exported as well.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{aead_open, aead_seal, Aead};

pub const KEM_ID: u16 = 0x0020;
pub const KDF_ID: u16 = 0x0001;
pub const AEAD_ID: u16 = 0x0001;

/// Encapsulated key length.
pub const N_ENC: usize = 32;
pub const N_PK: usize = 32;
pub const N_SK: usize = 32;
/// AEAD key length.
pub const N_K: usize = 16;
/// AEAD nonce length.
pub const N_N: usize = 12;
/// KDF output length.
pub const N_H: usize = 32;
/// AEAD tag length.
pub const N_T: usize = 16;

const MODE_BASE: u8 = 0x00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpkeError {
    /// A public key of the wrong length, or one that gives the all-zero shared secret.
    InvalidKey,
    /// Authentication failed.
    Open,
    /// The next sequence number would repeat a nonce.
    MessageLimit,
    /// More than the KDF can expand: 255 * N_H bytes, or 65535 with a label.
    TooLong,
}

impl std::fmt::Display for HpkeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HpkeError::InvalidKey => "invalid HPKE public key",
            HpkeError::Open => "HPKE message authentication failed",
            HpkeError::MessageLimit => "HPKE context sequence number exhausted",
            HpkeError::TooLong => "requested HPKE key material is too long",
        })
    }
}

impl std::error::Error for HpkeError {}

/// An X25519 private key. Wiped on drop.
pub struct PrivateKey {
    secret: x25519_dalek::StaticSecret,
}

impl PrivateKey {
    /// Panics when the OS cannot supply randomness.
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; N_SK]);
        onetdns_core::rng::fill_random(&mut *bytes);
        Self::from_bytes(&bytes)
    }

    /// DeriveKeyPair: the same input keying material always gives the same key.
    pub fn derive(ikm: &[u8]) -> Self {
        let prk = labeled_extract(&kem_suite_id(), b"", b"dkp_prk", ikm);
        let mut sk = Zeroizing::new([0u8; N_SK]);
        labeled_expand(&kem_suite_id(), &prk, b"sk", b"", &mut *sk)
            .expect("N_SK is within the HKDF limit");
        Self::from_bytes(&sk)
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

    /// Rejects a low-order point, which would fix the shared secret whatever this key is.
    fn dh(&self, peer: &[u8]) -> Result<Zeroizing<[u8; 32]>, HpkeError> {
        let peer: [u8; N_PK] = peer.try_into().map_err(|_| HpkeError::InvalidKey)?;
        let shared = self
            .secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(peer));
        if !shared.was_contributory() {
            return Err(HpkeError::InvalidKey);
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }
}

/// Encapsulates to `pk_r` with a fresh ephemeral key. Returns `enc`, which the receiver needs, and
/// the context that seals to it.
pub fn setup_sender(pk_r: &[u8], info: &[u8]) -> Result<([u8; N_ENC], SenderContext), HpkeError> {
    setup_sender_with(pk_r, info, &PrivateKey::generate())
}

fn setup_sender_with(
    pk_r: &[u8],
    info: &[u8],
    sk_e: &PrivateKey,
) -> Result<([u8; N_ENC], SenderContext), HpkeError> {
    let dh = sk_e.dh(pk_r)?;
    let enc = sk_e.public_key();
    let shared = extract_and_expand(&dh, &enc, pk_r);
    Ok((enc, SenderContext(KeySchedule::new(&shared, info))))
}

pub fn setup_receiver(
    enc: &[u8],
    sk_r: &PrivateKey,
    info: &[u8],
) -> Result<ReceiverContext, HpkeError> {
    let dh = sk_r.dh(enc)?;
    let shared = extract_and_expand(&dh, enc, &sk_r.public_key());
    Ok(ReceiverContext(KeySchedule::new(&shared, info)))
}

/// Seals messages in order. Separate from `ReceiverContext` so one context never both seals and
/// opens: the two directions share a key, and sealing on the receiving side would reuse the
/// sender's nonces.
pub struct SenderContext(KeySchedule);

impl SenderContext {
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let nonce = self.0.nonce();
        let next = self.0.seq.checked_add(1).ok_or(HpkeError::MessageLimit)?;
        let sealed = aead_seal(Aead::Aes128Gcm, &*self.0.key, &nonce, aad, plaintext);
        self.0.seq = next;
        Ok(sealed)
    }

    pub fn export(&self, context: &[u8], out: &mut [u8]) -> Result<(), HpkeError> {
        self.0.export(context, out)
    }
}

/// Opens messages in the order they were sealed. A failed open does not advance the sequence.
pub struct ReceiverContext(KeySchedule);

impl ReceiverContext {
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let nonce = self.0.nonce();
        let next = self.0.seq.checked_add(1).ok_or(HpkeError::MessageLimit)?;
        let plaintext = aead_open(Aead::Aes128Gcm, &*self.0.key, &nonce, aad, ciphertext)
            .map_err(|_| HpkeError::Open)?;
        self.0.seq = next;
        Ok(plaintext)
    }

    pub fn export(&self, context: &[u8], out: &mut [u8]) -> Result<(), HpkeError> {
        self.0.export(context, out)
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
        let suite = hpke_suite_id();
        let psk_id_hash = labeled_extract(&suite, b"", b"psk_id_hash", b"");
        let info_hash = labeled_extract(&suite, b"", b"info_hash", info);
        let mut context = Vec::with_capacity(1 + 2 * N_H);
        context.push(MODE_BASE);
        context.extend_from_slice(&*psk_id_hash);
        context.extend_from_slice(&*info_hash);

        let secret = labeled_extract(&suite, shared_secret, b"secret", b"");
        let mut schedule = KeySchedule {
            key: Zeroizing::new([0; N_K]),
            base_nonce: Zeroizing::new([0; N_N]),
            exporter_secret: Zeroizing::new([0; N_H]),
            seq: 0,
        };
        for (label, out) in [
            (&b"key"[..], &mut schedule.key[..]),
            (b"base_nonce", &mut schedule.base_nonce[..]),
            (b"exp", &mut schedule.exporter_secret[..]),
        ] {
            labeled_expand(&suite, &secret, label, &context, out)
                .expect("Key schedule outputs are within the HKDF limit");
        }
        schedule
    }

    fn nonce(&self) -> [u8; N_N] {
        let mut nonce = *self.base_nonce;
        for (byte, seq) in nonce[N_N - 8..].iter_mut().zip(self.seq.to_be_bytes()) {
            *byte ^= seq;
        }
        nonce
    }

    fn export(&self, context: &[u8], out: &mut [u8]) -> Result<(), HpkeError> {
        labeled_expand(
            &hpke_suite_id(),
            &self.exporter_secret,
            b"sec",
            context,
            out,
        )
    }
}

/// The suite's KDF Extract, unlabeled.
pub fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; N_H]> {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; N_H]);
    out.copy_from_slice(&prk);
    out
}

/// The suite's KDF Expand, unlabeled.
pub fn expand(prk: &[u8; N_H], info: &[u8], out: &mut [u8]) -> Result<(), HpkeError> {
    Hkdf::<Sha256>::from_prk(prk)
        .expect("N_H is the SHA-256 PRK length")
        .expand(info, out)
        .map_err(|_| HpkeError::TooLong)
}

/// The suite's AEAD with a caller-supplied key and nonce. The caller must never reuse a nonce with
/// the same key.
pub fn seal(key: &[u8; N_K], nonce: &[u8; N_N], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    aead_seal(Aead::Aes128Gcm, key, nonce, aad, plaintext)
}

pub fn open(
    key: &[u8; N_K],
    nonce: &[u8; N_N],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    aead_open(Aead::Aes128Gcm, key, nonce, aad, ciphertext).map_err(|_| HpkeError::Open)
}

/// DHKEM's ExtractAndExpand: binds the shared secret to both public keys.
fn extract_and_expand(dh: &[u8; 32], enc: &[u8], pk_r: &[u8]) -> Zeroizing<[u8; 32]> {
    let suite = kem_suite_id();
    let prk = labeled_extract(&suite, b"", b"eae_prk", dh);
    let mut kem_context = Vec::with_capacity(N_ENC + N_PK);
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(pk_r);
    let mut shared = Zeroizing::new([0u8; 32]);
    labeled_expand(&suite, &prk, b"shared_secret", &kem_context, &mut *shared)
        .expect("The shared secret is within the HKDF limit");
    shared
}

fn kem_suite_id() -> [u8; 5] {
    let [high, low] = KEM_ID.to_be_bytes();
    [b'K', b'E', b'M', high, low]
}

fn hpke_suite_id() -> [u8; 10] {
    let mut id = [0u8; 10];
    id[..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&KEM_ID.to_be_bytes());
    id[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    id[8..].copy_from_slice(&AEAD_ID.to_be_bytes());
    id
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; N_H]> {
    let mut labeled = Zeroizing::new(Vec::with_capacity(
        7 + suite_id.len() + label.len() + ikm.len(),
    ));
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    extract(salt, &labeled)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; N_H],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), HpkeError> {
    let length = u16::try_from(out.len()).map_err(|_| HpkeError::TooLong)?;
    let mut labeled = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled.extend_from_slice(&length.to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    let result = expand(prk, &labeled, out);
    labeled.zeroize();
    result
}

#[cfg(test)]
#[path = "../tests/unit/hpke.rs"]
mod tests;
