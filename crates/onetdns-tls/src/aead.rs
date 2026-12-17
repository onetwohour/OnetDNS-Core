//! Record protection. The nonce is the base IV XORed with the sequence number, which grows by one
//! per record.
//!
//! Reusing a nonce with the same key breaks AEAD completely, so when the sequence number would
//! overflow this fails instead of continuing.

use std::mem::{ManuallyDrop, MaybeUninit};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::Zeroize;

use crate::msg::consts;
use crate::record::{self, ContentType, TlsRecord, LEGACY_VERSION, MAX_FRAGMENT};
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

pub const TAG_LEN: usize = 16;

/// A key expanded once for every message under it. The AES crates keep a large expanded key and
/// leave it behind when dropped, so it lives in a `WipedBox`; ChaCha20-Poly1305 keeps only the key
/// and wipes it itself.
pub enum AeadKey {
    Aes128Gcm(WipedBox<Aes128Gcm>),
    Aes256Gcm(WipedBox<Aes256Gcm>),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl AeadKey {
    /// Internal when the key length does not fit the algorithm, a local fault unrelated to the
    /// peer.
    pub fn new(aead: Aead, key: &[u8]) -> Result<Self, TlsError> {
        let key = match aead {
            Aead::Aes128Gcm => {
                Aes128Gcm::new_from_slice(key).map(|c| Self::Aes128Gcm(WipedBox::new(c)))
            }
            Aead::Aes256Gcm => {
                Aes256Gcm::new_from_slice(key).map(|c| Self::Aes256Gcm(WipedBox::new(c)))
            }
            Aead::ChaCha20Poly1305 => {
                ChaCha20Poly1305::new_from_slice(key).map(Self::ChaCha20Poly1305)
            }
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
            Self::Aes128Gcm(c) => c.encrypt_in_place_detached(nonce, aad, msg),
            Self::Aes256Gcm(c) => c.encrypt_in_place_detached(nonce, aad, msg),
            Self::ChaCha20Poly1305(c) => c.encrypt_in_place_detached(nonce, aad, msg),
        }
        .map_err(|_| TlsError::Internal)?;
        Ok(tag.into())
    }

    /// Encrypts `buf[from..]` in place and appends the tag.
    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut Vec<u8>,
        from: usize,
    ) -> Result<(), TlsError> {
        let tag = self.seal_detached(nonce, aad, &mut buf[from..])?;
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
            Self::Aes128Gcm(c) => c.decrypt_in_place_detached(nonce, aad, msg, tag),
            Self::Aes256Gcm(c) => c.decrypt_in_place_detached(nonce, aad, msg, tag),
            Self::ChaCha20Poly1305(c) => c.decrypt_in_place_detached(nonce, aad, msg, tag),
        }
        .map_err(|_| TlsError::Decrypt)?;
        Ok(len)
    }

    /// The heap the expanded key occupies.
    pub fn heap_bytes(&self) -> usize {
        match self {
            Self::Aes128Gcm(_) => size_of::<Aes128Gcm>(),
            Self::Aes256Gcm(_) => size_of::<Aes256Gcm>(),
            Self::ChaCha20Poly1305(_) => 0,
        }
    }
}

/// Owns a value on the heap and overwrites its bytes with zeros once it is dropped.
pub struct WipedBox<T>(Box<ManuallyDrop<T>>);

impl<T> WipedBox<T> {
    pub fn new(value: T) -> Self {
        Self(Box::new(ManuallyDrop::new(value)))
    }
}

impl<T> std::ops::Deref for WipedBox<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> Drop for WipedBox<T> {
    fn drop(&mut self) {
        let value: *mut ManuallyDrop<T> = &mut *self.0;
        // SAFETY: the value is dropped here and never used again. Its bytes are only written
        // afterwards, through `MaybeUninit` since dropping may leave them uninitialized.
        unsafe {
            ManuallyDrop::drop(&mut *value);
            std::slice::from_raw_parts_mut(value.cast::<MaybeUninit<u8>>(), size_of::<T>())
                .zeroize();
        }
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
    /// Wipes `key` once it is expanded. Panics when its length does not fit `aead`; the key
    /// schedule takes both from one cipher suite.
    pub fn new(aead: Aead, mut key: Vec<u8>, iv: [u8; 12]) -> Self {
        let expanded = AeadKey::new(aead, &key);
        key.zeroize();
        Self {
            key: expanded.expect("Cipher key length must match the algorithm"),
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

    /// The protected record carrying `plaintext`, header included. Fails when the sequence number
    /// would overflow; wrapping would repeat the nonce. Internal when the plaintext exceeds the
    /// record limit: the caller failed to split it, so the peer must not be told record_overflow.
    pub fn seal(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        if plaintext.len() > MAX_FRAGMENT {
            return Err(TlsError::Internal);
        }
        if self.seq >= self.key.aead().encryption_limit() {
            return Err(TlsError::SeqExhausted);
        }
        let header = Self::aad(plaintext.len() + 1 + TAG_LEN);
        let mut record = Vec::with_capacity(header.len() + plaintext.len() + 1 + TAG_LEN);
        record.extend_from_slice(&header);
        record.extend_from_slice(plaintext);
        record.push(content_type.0);
        self.key
            .seal_in_place(&self.nonce(), &header, &mut record, header.len())?;
        self.seq = self.seq.checked_add(1).ok_or(TlsError::SeqExhausted)?;
        Ok(record)
    }

    /// Leaves room for the update message itself.
    pub(crate) fn needs_key_update(&self) -> bool {
        self.seq >= self.key.aead().encryption_limit().saturating_sub(1)
    }

    #[cfg(test)]
    pub(crate) fn move_to_last_encryption_for_test(&mut self) {
        self.seq = self.key.aead().encryption_limit().saturating_sub(1);
    }

    /// Fails when authentication fails. A different outer version changes the authenticated data so
    /// the record would not open anyway; it is rejected before trying, with the same Decrypt
    /// reason. If no content type is left after stripping padding, it is unexpected_message, as RFC
    /// 8446 requires. RecordOverflow when the plaintext with content type and padding exceeds 2^14
    /// + 1 bytes; the outer record's extra 256 bytes are for the tag and expansion, not plaintext.
    pub fn open(&mut self, record: TlsRecord) -> Result<(ContentType, Vec<u8>), TlsError> {
        if record.content_type != ContentType::ApplicationData {
            return Err(TlsError::UnexpectedMessage);
        }
        if record.version != LEGACY_VERSION {
            return Err(TlsError::Decrypt);
        }
        let mut plain = record.fragment;
        let aad = Self::aad(plain.len());
        let len = self.key.open_in_place(&self.nonce(), &aad, &mut plain)?;
        self.seq = self.seq.checked_add(1).ok_or(TlsError::SeqExhausted)?;
        if len > MAX_FRAGMENT + 1 {
            return Err(TlsError::RecordOverflow);
        }
        plain.truncate(len);

        while plain.last() == Some(&0) {
            plain.pop();
        }
        let ct = plain.pop().ok_or(TlsError::UnexpectedMessage)?;
        Ok((ContentType(ct), plain))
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
mod tests {
    use super::*;
    use crate::testing::library_seal;

    const KEYS: [(Aead, &[u8]); 3] = [
        (Aead::Aes128Gcm, &[0x11; 16]),
        (Aead::Aes256Gcm, &[0x22; 32]),
        (Aead::ChaCha20Poly1305, &[0x33; 32]),
    ];

    #[test]
    /// RFC 8446 lays a record out as the header, then the AEAD output over the plaintext and its
    /// content type, with the header as additional data and the nonce moving with the sequence.
    fn a_sealed_record_is_the_header_and_the_aead_output() {
        let iv = [0x24; 12];
        for (aead, key) in KEYS {
            let mut sender = RecordCrypto::new(aead, key.to_vec(), iv);
            for (seq, content_type) in [(0, ContentType::Handshake), (1, ContentType::Alert)] {
                let record = sender.seal(content_type, b"dns").unwrap();
                let header = [23, 3, 3, 0, 3 + 1 + 16];
                let mut nonce = iv;
                nonce[11] ^= seq;
                let inner = [b'd', b'n', b's', content_type.0];
                let expected = library_seal(aead, key, &nonce, &header, &inner);
                assert_eq!(record, [&header[..], &expected].concat(), "{aead:?}");
            }
        }
    }

    #[test]
    fn a_key_of_the_wrong_length_is_a_local_fault() {
        for (aead, key) in KEYS {
            let wrong = vec![0; key.len() + 1];
            assert!(matches!(
                AeadKey::new(aead, &wrong),
                Err(TlsError::Internal)
            ));
        }
    }

    #[test]
    fn a_wiped_box_drops_its_value_once() {
        let value = std::rc::Rc::new(());
        drop(WipedBox::new(value.clone()));
        assert_eq!(std::rc::Rc::strong_count(&value), 1);
    }

    fn roundtrip(aead: Aead, key: Vec<u8>) {
        let iv = [0x24u8; 12];
        let mut enc = RecordCrypto::new(aead, key.clone(), iv);
        let mut dec = RecordCrypto::new(aead, key, iv);

        let rec =
            TlsRecord::from_wire(&enc.seal(ContentType::Handshake, b"finished-data").unwrap());
        assert_eq!(rec.content_type, ContentType::ApplicationData);
        let (ct, pt) = dec.open(rec.clone()).unwrap();
        assert_eq!(ct, ContentType::Handshake);
        assert_eq!(pt, b"finished-data");

        let rec2 = TlsRecord::from_wire(
            &enc.seal(ContentType::ApplicationData, b"finished-data")
                .unwrap(),
        );
        assert_ne!(rec.fragment, rec2.fragment);
        let (ct2, pt2) = dec.open(rec2).unwrap();
        assert_eq!(ct2, ContentType::ApplicationData);
        assert_eq!(pt2, b"finished-data");
    }

    #[test]
    fn aes128gcm_roundtrip() {
        roundtrip(Aead::Aes128Gcm, vec![0x11; 16]);
    }
    #[test]
    fn aes256gcm_roundtrip() {
        roundtrip(Aead::Aes256Gcm, vec![0x22; 32]);
    }
    #[test]
    fn chacha20poly1305_roundtrip() {
        roundtrip(Aead::ChaCha20Poly1305, vec![0x33; 32]);
    }

    #[test]
    fn tamper_detected() {
        let key = vec![0x11; 16];
        let iv = [0u8; 12];
        let mut enc = RecordCrypto::new(Aead::Aes128Gcm, key.clone(), iv);
        let mut dec = RecordCrypto::new(Aead::Aes128Gcm, key, iv);
        let mut rec =
            TlsRecord::from_wire(&enc.seal(ContentType::ApplicationData, b"secret").unwrap());
        rec.fragment[0] ^= 0xFF;
        assert_eq!(dec.open(rec), Err(TlsError::Decrypt));
    }

    #[test]
    fn wrong_key_fails() {
        let iv = [0u8; 12];
        let mut enc = RecordCrypto::new(Aead::ChaCha20Poly1305, vec![0xAA; 32], iv);
        let mut dec = RecordCrypto::new(Aead::ChaCha20Poly1305, vec![0xBB; 32], iv);
        let rec = TlsRecord::from_wire(&enc.seal(ContentType::ApplicationData, b"secret").unwrap());
        assert!(dec.open(rec).is_err());
    }

    #[test]
    /// Rejects tampering with the outer type and version before decrypting.
    fn protected_record_header_is_canonical() {
        let key = vec![0x11; 16];
        let iv = [0x22; 12];
        let mut sender = RecordCrypto::new(Aead::Aes128Gcm, key.clone(), iv);
        let record =
            TlsRecord::from_wire(&sender.seal(ContentType::ApplicationData, b"dns").unwrap());

        let mut wrong_type = record.clone();
        wrong_type.content_type = ContentType::Handshake;
        let mut receiver = RecordCrypto::new(Aead::Aes128Gcm, key.clone(), iv);
        assert_eq!(receiver.open(wrong_type), Err(TlsError::UnexpectedMessage));
        assert_eq!(
            receiver.open(record.clone()),
            Ok((ContentType::ApplicationData, b"dns".to_vec()))
        );

        let mut wrong_version = record;
        wrong_version.version = 0x0302;
        let mut receiver = RecordCrypto::new(Aead::Aes128Gcm, key, iv);
        assert_eq!(receiver.open(wrong_version), Err(TlsError::Decrypt));
    }

    #[test]
    fn all_zero_inner_plaintext_is_unexpected() {
        let key = vec![0x11; 16];
        let iv = [0x22; 12];
        let nonce = RecordCrypto::new(Aead::Aes128Gcm, key.clone(), iv).nonce();
        let inner = [0u8; 4];
        let aad = RecordCrypto::aad(inner.len() + TAG_LEN);
        let fragment = aead_seal(Aead::Aes128Gcm, &key, &nonce, &aad, &inner);
        let record = TlsRecord::new(ContentType::ApplicationData, fragment);
        let mut receiver = RecordCrypto::new(Aead::Aes128Gcm, key, iv);
        assert_eq!(receiver.open(record), Err(TlsError::UnexpectedMessage));
    }

    #[test]
    /// The limit covers the whole plaintext with content type and padding, as RFC 8446 sets it,
    /// even when the content left after stripping padding fits.
    fn padded_inner_plaintext_over_the_limit_is_record_overflow() {
        let key = vec![0x11; 16];
        let iv = [0x22; 12];
        let nonce = RecordCrypto::new(Aead::Aes128Gcm, key.clone(), iv).nonce();
        let open = |inner: &[u8]| {
            let aad = RecordCrypto::aad(inner.len() + TAG_LEN);
            let fragment = aead_seal(Aead::Aes128Gcm, &key, &nonce, &aad, inner);
            RecordCrypto::new(Aead::Aes128Gcm, key.clone(), iv)
                .open(TlsRecord::new(ContentType::ApplicationData, fragment))
                .map(|(_, plaintext)| plaintext.len())
        };
        let mut inner = vec![0x7a; MAX_FRAGMENT];
        inner.push(ContentType::ApplicationData.0);
        assert_eq!(open(&inner), Ok(MAX_FRAGMENT));
        inner.push(0);
        assert_eq!(open(&inner), Err(TlsError::RecordOverflow));
    }

    #[test]
    /// Wrapping would repeat the nonce.
    fn seq_exhaustion_fails_closed() {
        let key = vec![0x11; 32];
        let iv = [0u8; 12];
        let mut enc = RecordCrypto::new(Aead::ChaCha20Poly1305, key, iv);
        enc.seq = u64::MAX;

        assert_eq!(
            enc.seal(ContentType::ApplicationData, b"x"),
            Err(TlsError::SeqExhausted)
        );
    }

    #[test]
    fn aes_gcm_key_usage_limit_fails_closed() {
        for (aead, key) in [
            (Aead::Aes128Gcm, vec![0x11; 16]),
            (Aead::Aes256Gcm, vec![0x22; 32]),
        ] {
            let mut enc = RecordCrypto::new(aead, key, [0; 12]);
            enc.seq = 1 << 24;
            assert_eq!(
                enc.seal(ContentType::ApplicationData, b"x"),
                Err(TlsError::SeqExhausted)
            );
        }
    }

    #[test]
    /// A local fault, not the peer's.
    fn oversized_plaintext_is_rejected_before_encryption() {
        let mut crypto = RecordCrypto::new(Aead::Aes128Gcm, vec![0x11; 16], [0; 12]);
        assert_eq!(
            crypto.seal(
                ContentType::ApplicationData,
                &vec![0; crate::record::MAX_FRAGMENT + 1]
            ),
            Err(TlsError::Internal)
        );
        assert_eq!(crypto.seq, 0);
    }

    #[test]
    fn suite_to_aead() {
        assert_eq!(
            aead_for_suite(consts::TLS_AES_128_GCM_SHA256),
            Some(Aead::Aes128Gcm)
        );
        assert_eq!(
            aead_for_suite(consts::TLS_AES_256_GCM_SHA384),
            Some(Aead::Aes256Gcm)
        );
        assert_eq!(
            aead_for_suite(consts::TLS_CHACHA20_POLY1305_SHA256),
            Some(Aead::ChaCha20Poly1305)
        );
        assert_eq!(aead_for_suite(0), None);
    }
}
