//! Record protection. The nonce is the base IV XORed with the sequence number, which grows by one
//! per record.
//!
//! Reusing a nonce with the same key breaks AEAD completely, so when the sequence number would
//! overflow this fails instead of continuing.

use aes::{Aes128Enc, Aes256Enc};
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{AesGcm, Nonce, Tag};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::{Zeroize, Zeroizing};

use crate::msg::consts;
use crate::record::{self, ContentType, TlsRecord, HEADER_LEN, LEGACY_VERSION, MAX_FRAGMENT};
use crate::TlsError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aead {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

/// Records per AES-GCM key; more conservative than RFC 9846.
const AES_GCM_MAX_ENCRYPTED_RECORDS: u64 = 1 << 24;

impl Aead {
    pub(crate) fn encryption_limit(self) -> u64 {
        match self {
            Aead::Aes128Gcm | Aead::Aes256Gcm => AES_GCM_MAX_ENCRYPTED_RECORDS,
            Aead::ChaCha20Poly1305 => u64::MAX,
        }
    }
}

pub fn aead_for_suite(suite: u16) -> Option<Aead> {
    match suite {
        consts::TLS_AES_128_GCM_SHA256 => Some(Aead::Aes128Gcm),
        consts::TLS_AES_256_GCM_SHA384 => Some(Aead::Aes256Gcm),
        consts::TLS_CHACHA20_POLY1305_SHA256 => Some(Aead::ChaCha20Poly1305),
        _ => None,
    }
}

/// `suites`, given in preference order for a CPU with AES instructions, in that of this one.
/// They are as many with AES-128-GCM, ChaCha20-Poly1305 and AES-256-GCM, in that order.
pub(crate) fn preferred<const N: usize>(suites: [u16; N]) -> [u16; N] {
    ranked(suites, has_aes_instructions())
}

/// Without the instructions ChaCha20-Poly1305 costs less than AES.
fn ranked<const N: usize>(mut suites: [u16; N], aes_instructions: bool) -> [u16; N] {
    if !aes_instructions {
        suites[..N / 3 * 2].rotate_left(N / 3);
    }
    suites
}

/// Whether AES-GCM runs on them, both its cipher and its authentication.
fn has_aes_instructions() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let found = is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq");
    #[cfg(target_arch = "aarch64")]
    let found = cfg!(all(aes_armv8, polyval_armv8))
        && std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull");
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    let found = false;
    found
}

pub const TAG_LEN: usize = 16;

/// Its round keys live for one message and are wiped after it.
type Aes128Gcm = AesGcm<Aes128Enc, U12>;
type Aes256Gcm = AesGcm<Aes256Enc, U12>;

/// Holds no AES round keys: with many connections open they take longer to load than to make.
pub enum AeadKey {
    Aes128Gcm(Zeroizing<[u8; 16]>),
    Aes256Gcm(Zeroizing<[u8; 32]>),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl AeadKey {
    /// Internal when the key length does not fit the algorithm, a local fault unrelated to the
    /// peer.
    pub fn new(aead: Aead, key: &[u8]) -> Result<Self, TlsError> {
        let key = match aead {
            Aead::Aes128Gcm => key
                .try_into()
                .map(|key| Self::Aes128Gcm(Zeroizing::new(key))),
            Aead::Aes256Gcm => key
                .try_into()
                .map(|key| Self::Aes256Gcm(Zeroizing::new(key))),
            Aead::ChaCha20Poly1305 => <&[u8; 32]>::try_from(key)
                .map(|key| Self::ChaCha20Poly1305(ChaCha20Poly1305::new(key.into()))),
        };
        key.map_err(|_| TlsError::Internal)
    }

    pub fn aead(&self) -> Aead {
        match self {
            Self::Aes128Gcm(_) => Aead::Aes128Gcm,
            Self::Aes256Gcm(_) => Aead::Aes256Gcm,
            Self::ChaCha20Poly1305(_) => Aead::ChaCha20Poly1305,
        }
    }

    /// Encrypts `msg` in place and returns the tag.
    pub fn seal_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        msg: &mut [u8],
    ) -> Result<[u8; TAG_LEN], TlsError> {
        let nonce = Nonce::from_slice(nonce);
        let tag = match self {
            Self::Aes128Gcm(key) => {
                Aes128Gcm::new((&**key).into()).encrypt_in_place_detached(nonce, aad, msg)
            }
            Self::Aes256Gcm(key) => {
                Aes256Gcm::new((&**key).into()).encrypt_in_place_detached(nonce, aad, msg)
            }
            Self::ChaCha20Poly1305(key) => key.encrypt_in_place_detached(nonce, aad, msg),
        }
        .map_err(|_| TlsError::Internal)?;
        Ok(tag.into())
    }

    /// Encrypts `buf[from..]` in place and appends the tag; a failure leaves none of it in `buf`.
    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut Vec<u8>,
        from: usize,
    ) -> Result<(), TlsError> {
        let tag = self
            .seal_detached(nonce, aad, &mut buf[from..])
            .inspect_err(|_| buf.truncate(from))?;
        buf.extend_from_slice(&tag);
        Ok(())
    }

    /// Opens `sealed`, the ciphertext followed by its tag, in place and returns the plaintext
    /// length. Decrypt when authentication fails.
    pub fn open_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        sealed: &mut [u8],
    ) -> Result<usize, TlsError> {
        let len = sealed.len().checked_sub(TAG_LEN).ok_or(TlsError::Decrypt)?;
        let (msg, tag) = sealed.split_at_mut(len);
        let (nonce, tag) = (Nonce::from_slice(nonce), Tag::from_slice(tag));
        match self {
            Self::Aes128Gcm(key) => {
                Aes128Gcm::new((&**key).into()).decrypt_in_place_detached(nonce, aad, msg, tag)
            }
            Self::Aes256Gcm(key) => {
                Aes256Gcm::new((&**key).into()).decrypt_in_place_detached(nonce, aad, msg, tag)
            }
            Self::ChaCha20Poly1305(key) => key.decrypt_in_place_detached(nonce, aad, msg, tag),
        }
        .map_err(|_| TlsError::Decrypt)?;
        Ok(len)
    }
}

pub struct RecordCrypto {
    key: AeadKey,
    iv: [u8; 12],
    seq: u64,
}

impl Drop for RecordCrypto {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

impl RecordCrypto {
    /// Panics when the length of `key` does not fit `aead`; the key schedule takes both from one
    /// cipher suite.
    pub fn new(aead: Aead, key: &[u8], iv: [u8; 12]) -> Self {
        Self {
            key: AeadKey::new(aead, key).expect("Cipher key length must match the algorithm"),
            iv,
            seq: 0,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        let seq = self.seq.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= seq[i];
        }
        n
    }

    /// The record header as is.
    fn aad(ct_len: usize) -> [u8; 5] {
        record::header(ContentType::ApplicationData, ct_len)
    }

    /// Protects the plaintext at the end of `out` where it lies, as the record that starts at
    /// `start` with room for its header. Fails when the sequence number would overflow; wrapping
    /// would repeat the nonce. Internal when the plaintext exceeds the record limit: the caller
    /// failed to split it, so the peer must not be told record_overflow.
    pub(crate) fn seal_from(
        &mut self,
        content_type: ContentType,
        start: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), TlsError> {
        let body = start + HEADER_LEN;
        let len = out.len() - body;
        if len > MAX_FRAGMENT {
            return Err(TlsError::Internal);
        }
        if self.seq >= self.key.aead().encryption_limit() {
            return Err(TlsError::SeqExhausted);
        }
        let header = Self::aad(len + 1 + TAG_LEN);
        out[start..body].copy_from_slice(&header);
        out.push(content_type.0);
        self.key.seal_in_place(&self.nonce(), &header, out, body)?;
        self.seq = self.seq.checked_add(1).ok_or(TlsError::SeqExhausted)?;
        Ok(())
    }

    /// Leaves room for the update message itself.
    pub(crate) fn needs_key_update(&self) -> bool {
        self.seq >= self.key.aead().encryption_limit().saturating_sub(1)
    }

    /// Decrypts `record` where it lies. Decrypt when authentication fails, and for another outer
    /// version, which the authenticated data covers. UnexpectedMessage when only padding is left,
    /// as RFC 8446 requires. RecordOverflow when the plaintext with content type and padding
    /// exceeds 2^14 + 1 bytes; the outer record's extra 256 bytes are for the tag and expansion.
    pub fn open<'a>(
        &mut self,
        record: TlsRecord<'a>,
    ) -> Result<(ContentType, &'a mut [u8]), TlsError> {
        if record.content_type != ContentType::ApplicationData {
            return Err(TlsError::UnexpectedMessage);
        }
        if record.version != LEGACY_VERSION {
            return Err(TlsError::Decrypt);
        }
        let sealed = record.fragment;
        let aad = Self::aad(sealed.len());
        let len = self.key.open_in_place(&self.nonce(), &aad, sealed)?;
        self.seq = self.seq.checked_add(1).ok_or(TlsError::SeqExhausted)?;
        if len > MAX_FRAGMENT + 1 {
            return Err(TlsError::RecordOverflow);
        }
        let inner = &mut sealed[..len];
        let last = inner.iter().rposition(|&byte| byte != 0);
        let last = last.ok_or(TlsError::UnexpectedMessage)?;
        Ok((ContentType(inner[last]), &mut inner[..last]))
    }
}

/// Seals one message under a key used for nothing else.
pub fn aead_seal(aead: Aead, key: &[u8], nonce: &[u8; 12], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut sealed = Vec::with_capacity(msg.len() + TAG_LEN);
    sealed.extend_from_slice(msg);
    AeadKey::new(aead, key)
        .and_then(|key| key.seal_in_place(nonce, aad, &mut sealed, 0))
        .expect("Cipher key length must match the algorithm");
    sealed
}

/// Internal when the key length does not fit the algorithm, a local fault unrelated to the peer;
/// Decrypt when authentication fails.
pub(crate) fn aead_open(
    aead: Aead,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, TlsError> {
    let key = AeadKey::new(aead, key)?;
    let mut plain = ct.to_vec();
    let len = key.open_in_place(nonce, aad, &mut plain)?;
    plain.truncate(len);
    Ok(plain)
}

#[cfg(test)]
#[path = "../tests/unit/aead.rs"]
mod tests;
