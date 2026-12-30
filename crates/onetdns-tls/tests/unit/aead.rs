use super::*;
use crate::testing::{appended, library_seal};

impl RecordCrypto {
    pub(crate) fn seal(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        appended(|out| self.seal_into(content_type, plaintext, out))
    }

    pub(crate) fn move_to_last_encryption_for_test(&mut self) {
        self.seq = self.key.aead().encryption_limit().saturating_sub(1);
    }
}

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

    let rec = TlsRecord::from_wire(&enc.seal(ContentType::Handshake, b"finished-data").unwrap());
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
    let mut rec = TlsRecord::from_wire(&enc.seal(ContentType::ApplicationData, b"secret").unwrap());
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
    let record = TlsRecord::from_wire(&sender.seal(ContentType::ApplicationData, b"dns").unwrap());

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
