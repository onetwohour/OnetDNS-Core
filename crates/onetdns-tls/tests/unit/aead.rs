use super::*;
use crate::record::HEADER_LEN;
use crate::testing::{appended, library_seal, record};
use crate::tls12::KeyType;

impl RecordCrypto {
    pub(crate) fn seal(
        &mut self,
        content_type: ContentType,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, TlsError> {
        appended(HEADER_LEN, plaintext, |start, out| {
            self.seal_from(content_type, start, out)
        })
    }

    pub(crate) fn unseal(&mut self, wire: &[u8]) -> Result<(ContentType, Vec<u8>), TlsError> {
        let mut wire = wire.to_vec();
        let (content_type, data) = self.open(TlsRecord::from_wire(&mut wire))?;
        Ok((content_type, data.to_vec()))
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
        let mut sender = RecordCrypto::new(aead, key, iv);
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

fn roundtrip(aead: Aead, key: &[u8]) {
    let iv = [0x24u8; 12];
    let mut enc = RecordCrypto::new(aead, key, iv);
    let mut dec = RecordCrypto::new(aead, key, iv);

    let mut seal = || enc.seal(ContentType::Handshake, b"finished-data").unwrap();
    let sealed = [seal(), seal()];
    assert_ne!(sealed[0], sealed[1]);
    for record in sealed {
        let opened = (ContentType::Handshake, b"finished-data".to_vec());
        assert_eq!(dec.unseal(&record), Ok(opened));
    }
}

#[test]
fn aes128gcm_roundtrip() {
    roundtrip(Aead::Aes128Gcm, &[0x11; 16]);
}
#[test]
fn aes256gcm_roundtrip() {
    roundtrip(Aead::Aes256Gcm, &[0x22; 32]);
}
#[test]
fn chacha20poly1305_roundtrip() {
    roundtrip(Aead::ChaCha20Poly1305, &[0x33; 32]);
}

#[test]
fn tamper_detected() {
    let key = vec![0x11; 16];
    let iv = [0u8; 12];
    let mut enc = RecordCrypto::new(Aead::Aes128Gcm, &key, iv);
    let mut dec = RecordCrypto::new(Aead::Aes128Gcm, &key, iv);
    let mut sealed = enc.seal(ContentType::ApplicationData, b"secret").unwrap();
    sealed[HEADER_LEN] ^= 0xFF;
    assert_eq!(dec.unseal(&sealed), Err(TlsError::Decrypt));
}

#[test]
fn wrong_key_fails() {
    let iv = [0u8; 12];
    let mut enc = RecordCrypto::new(Aead::ChaCha20Poly1305, &[0xAA; 32], iv);
    let mut dec = RecordCrypto::new(Aead::ChaCha20Poly1305, &[0xBB; 32], iv);
    let sealed = enc.seal(ContentType::ApplicationData, b"secret").unwrap();
    assert!(dec.unseal(&sealed).is_err());
}

#[test]
/// Rejects tampering with the outer type and version before decrypting.
fn protected_record_header_is_canonical() {
    let key = vec![0x11; 16];
    let iv = [0x22; 12];
    let mut sender = RecordCrypto::new(Aead::Aes128Gcm, &key, iv);
    let sealed = sender.seal(ContentType::ApplicationData, b"dns").unwrap();

    let mut wrong_type = sealed.clone();
    wrong_type[0] = ContentType::Handshake.0;
    let mut receiver = RecordCrypto::new(Aead::Aes128Gcm, &key, iv);
    assert_eq!(
        receiver.unseal(&wrong_type),
        Err(TlsError::UnexpectedMessage)
    );
    assert_eq!(
        receiver.unseal(&sealed),
        Ok((ContentType::ApplicationData, b"dns".to_vec()))
    );

    let mut wrong_version = sealed;
    wrong_version[2] = 2;
    let mut receiver = RecordCrypto::new(Aead::Aes128Gcm, &key, iv);
    assert_eq!(receiver.unseal(&wrong_version), Err(TlsError::Decrypt));
}

#[test]
fn all_zero_inner_plaintext_is_unexpected() {
    let key = vec![0x11; 16];
    let iv = [0x22; 12];
    let nonce = RecordCrypto::new(Aead::Aes128Gcm, &key, iv).nonce();
    let inner = [0u8; 4];
    let aad = RecordCrypto::aad(inner.len() + TAG_LEN);
    let fragment = aead_seal(Aead::Aes128Gcm, &key, &nonce, &aad, &inner);
    let sealed = record(ContentType::ApplicationData, &fragment);
    let mut receiver = RecordCrypto::new(Aead::Aes128Gcm, &key, iv);
    assert_eq!(receiver.unseal(&sealed), Err(TlsError::UnexpectedMessage));
}

#[test]
/// The limit covers the whole plaintext with content type and padding, as RFC 8446 sets it,
/// even when the content left after stripping padding fits.
fn padded_inner_plaintext_over_the_limit_is_record_overflow() {
    let key = vec![0x11; 16];
    let iv = [0x22; 12];
    let nonce = RecordCrypto::new(Aead::Aes128Gcm, &key, iv).nonce();
    let open = |inner: &[u8]| {
        let aad = RecordCrypto::aad(inner.len() + TAG_LEN);
        let fragment = aead_seal(Aead::Aes128Gcm, &key, &nonce, &aad, inner);
        RecordCrypto::new(Aead::Aes128Gcm, &key, iv)
            .unseal(&record(ContentType::ApplicationData, &fragment))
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
    let mut enc = RecordCrypto::new(Aead::ChaCha20Poly1305, &key, iv);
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
        let mut enc = RecordCrypto::new(aead, &key, [0; 12]);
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
    let mut crypto = RecordCrypto::new(Aead::Aes128Gcm, &[0x11; 16], [0; 12]);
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
fn chacha20_comes_first_on_a_cpu_without_aes_instructions() {
    use crate::tls12::{suite_info, SUITES};
    use Aead::*;
    for (aes_instructions, order) in [
        (true, [Aes128Gcm, ChaCha20Poly1305, Aes256Gcm]),
        (false, [ChaCha20Poly1305, Aes128Gcm, Aes256Gcm]),
    ] {
        let suites = ranked(crate::negotiate::TLS13_SUITES, aes_instructions);
        assert_eq!(suites.map(|suite| aead_for_suite(suite).unwrap()), order);
        let suites = ranked(SUITES, aes_instructions).map(|suite| suite_info(suite).unwrap());
        assert_eq!(
            suites.map(|suite| suite.aead),
            order.map(|aead| [aead; 2]).concat()[..]
        );
        let keys = suites.map(|suite| suite.key_type);
        assert!(keys
            .chunks(2)
            .all(|pair| pair == [KeyType::Ecdsa, KeyType::Rsa]));
    }
}

#[test]
fn the_build_has_the_flags_of_the_cipher_crates() {
    assert!(
        cfg!(all(aes_armv8, polyval_armv8, poly1305_force_soft)),
        "RUSTFLAGS 가 .cargo/config.toml 의 플래그를 대신했습니다"
    );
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
