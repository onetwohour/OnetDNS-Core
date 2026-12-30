use super::*;
use crate::record::HEADER_LEN;
use crate::testing::{appended, library_seal, record};

impl Tls12RecordCrypto {
    fn seal(&mut self, content_type: ContentType, plaintext: &[u8]) -> Result<Vec<u8>, TlsError> {
        let prefix = HEADER_LEN + self.explicit_len();
        appended(prefix, plaintext, |start, out| {
            self.seal_from(content_type, start, out)
        })
    }

    fn unseal(&mut self, wire: &[u8]) -> Result<Vec<u8>, TlsError> {
        let mut wire = wire.to_vec();
        let data = self.open(TlsRecord::from_wire(&mut wire))?;
        Ok(data.to_vec())
    }
}

#[test]
fn prf_deterministic_and_length() {
    let out = prf(Hash::Sha256, b"secret", "label", b"seed", 100);
    assert_eq!(out.len(), 100);

    assert_eq!(out, prf(Hash::Sha256, b"secret", "label", b"seed", 100));

    assert_eq!(
        &prf(Hash::Sha256, b"secret", "label", b"seed", 40),
        &out[..40]
    );

    assert_ne!(
        prf(Hash::Sha384, b"secret", "label", b"seed", 48),
        out[..48]
    );
}

#[test]
fn master_and_keyblock_symmetry() {
    let pms = [7u8; 32];
    let cr = [1u8; 32];
    let sr = [2u8; 32];
    let ms = extended_master_secret(Hash::Sha256, &pms, &[3; 32]);
    assert_eq!(ms.len(), 48);
    let gcm = suite_info(suites::ECDHE_ECDSA_AES128_GCM_SHA256).unwrap();
    let km = key_material(&gcm, &ms, &cr, &sr);
    assert_eq!(km.client_key.len(), 16);
    assert_eq!(km.server_key.len(), 16);
    assert_eq!(km.client_iv.len(), 4);
    assert_ne!(km.client_key, km.server_key);
    assert_ne!(km.client_iv, km.server_iv);

    let chacha = suite_info(suites::ECDHE_ECDSA_CHACHA20_SHA256).unwrap();
    let km = key_material(&chacha, &ms, &cr, &sr);
    assert_eq!(km.client_key.len(), 32);
    assert_eq!(
        km.client_iv.len(),
        12,
        "RFC 7905 는 키 블록에서 12 바이트 고정 nonce 를 가져오게 합니다"
    );
    assert_eq!(km.server_iv.len(), 12);
}

#[test]
/// No explicit nonce: only ciphertext and tag are carried, and the nonce is the fixed part
/// XORed with the sequence number.
fn chacha20_record_follows_rfc7905() {
    let key = vec![0x5au8; 32];
    let iv: Vec<u8> = (0u8..12).collect();
    let mut enc = Tls12RecordCrypto::new(Aead::ChaCha20Poly1305, key.clone(), iv.clone()).unwrap();
    let mut dec = Tls12RecordCrypto::new(Aead::ChaCha20Poly1305, key.clone(), iv.clone()).unwrap();

    let first = enc.seal(ContentType::Handshake, b"finished").unwrap();
    let second = enc.seal(ContentType::ApplicationData, b"query").unwrap();
    assert_eq!(
        first.len(),
        HEADER_LEN + 8 + 16,
        "명시 nonce 를 싣지 않아야 합니다"
    );

    let mut nonce: [u8; 12] = iv.clone().try_into().unwrap();
    nonce[11] ^= 1;
    let aad = Tls12RecordCrypto::aad(1, ContentType::ApplicationData, 5);
    let expected = library_seal(Aead::ChaCha20Poly1305, &key, &nonce, &aad, b"query");
    assert_eq!(
        second[HEADER_LEN..],
        expected,
        "nonce 는 고정 부분과 일련번호의 XOR 입니다"
    );

    assert_eq!(dec.unseal(&first), Ok(b"finished".to_vec()));
    assert_eq!(dec.unseal(&second), Ok(b"query".to_vec()));
}

#[test]
/// The record carries the sequence number as the explicit nonce, then the AEAD output, and the
/// nonce is the fixed part followed by that number (RFC 5288).
fn aes_gcm_record_carries_its_explicit_nonce() {
    let key = vec![0x33u8; 16];
    let salt = vec![0xAB, 0xCD, 0xEF, 0x12];
    let mut enc = Tls12RecordCrypto::new(Aead::Aes128Gcm, key.clone(), salt.clone()).unwrap();
    for seq in 0..2u64 {
        let record = enc.seal(ContentType::Handshake, b"dns").unwrap();
        assert_eq!(record[0], ContentType::Handshake.0);
        let nonce: [u8; 12] = [&salt[..], &seq.to_be_bytes()].concat().try_into().unwrap();
        let aad = Tls12RecordCrypto::aad(seq, ContentType::Handshake, 3);
        let sealed = library_seal(Aead::Aes128Gcm, &key, &nonce, &aad, b"dns");
        assert_eq!(
            record[HEADER_LEN..],
            [&seq.to_be_bytes()[..], &sealed].concat()
        );
    }
}

#[test]
/// RFC 5288 leaves the explicit nonce to the sender, which need not use the sequence number.
fn aes_gcm_record_is_opened_with_the_nonce_it_carries() {
    let (key, salt, explicit) = ([0x33; 16], [0xAB, 0xCD, 0xEF, 0x12], [7; 8]);
    let nonce: [u8; 12] = [&salt[..], &explicit].concat().try_into().unwrap();
    let aad = Tls12RecordCrypto::aad(0, ContentType::ApplicationData, 3);
    let sealed = library_seal(Aead::Aes128Gcm, &key, &nonce, &aad, b"dns");
    let fragment = [&explicit[..], &sealed].concat();
    let mut dec = Tls12RecordCrypto::new(Aead::Aes128Gcm, key.to_vec(), salt.to_vec()).unwrap();
    assert_eq!(
        dec.unseal(&record(ContentType::ApplicationData, &fragment)),
        Ok(b"dns".to_vec())
    );
}

#[test]
fn record_crypto_rejects_wrong_key_or_iv_length() {
    assert!(Tls12RecordCrypto::new(Aead::ChaCha20Poly1305, vec![0; 32], vec![0; 4]).is_err());
    assert!(Tls12RecordCrypto::new(Aead::Aes128Gcm, vec![0; 16], vec![0; 12]).is_err());
    assert!(Tls12RecordCrypto::new(Aead::Aes128Gcm, vec![0; 32], vec![0; 4]).is_err());
}

#[test]
/// Rejected before decrypting.
fn oversized_ciphertext_is_record_overflow() {
    for (aead, key, iv, explicit) in [
        (Aead::Aes128Gcm, vec![0x11; 16], vec![0; 4], 8),
        (Aead::ChaCha20Poly1305, vec![0x11; 32], vec![0; 12], 0),
    ] {
        let mut dec = Tls12RecordCrypto::new(aead, key, iv).unwrap();
        let fragment = vec![0; explicit + crate::record::MAX_FRAGMENT + 1 + 16];
        let record = record(ContentType::ApplicationData, &fragment);
        assert_eq!(dec.unseal(&record), Err(TlsError::RecordOverflow));
    }
}

#[test]
fn record_crypto_roundtrip() {
    let key = vec![0x33u8; 16];
    let salt = vec![0xAB, 0xCD, 0xEF, 0x12];
    let mut enc = Tls12RecordCrypto::new(Aead::Aes128Gcm, key.clone(), salt.clone()).unwrap();
    let mut dec = Tls12RecordCrypto::new(Aead::Aes128Gcm, key, salt).unwrap();

    let data = [0x5a; MAX_FRAGMENT];
    let mut seal = || enc.seal(ContentType::ApplicationData, &data).unwrap();
    let sealed = [seal(), seal()];
    assert_ne!(sealed[0], sealed[1]);
    for record in sealed {
        assert_eq!(record[0], ContentType::ApplicationData.0);
        assert_eq!(record.len(), HEADER_LEN + 8 + MAX_FRAGMENT + 16);
        assert_eq!(dec.unseal(&record), Ok(data.to_vec()));
    }
}

#[test]
fn record_crypto_tamper_and_reorder_rejected() {
    let key = vec![0x44u8; 32];
    let salt = vec![0u8; 4];
    let mut enc = Tls12RecordCrypto::new(Aead::Aes256Gcm, key.clone(), salt.clone()).unwrap();
    let mut dec = Tls12RecordCrypto::new(Aead::Aes256Gcm, key, salt).unwrap();
    let mut tampered = enc.seal(ContentType::ApplicationData, b"secret").unwrap();
    tampered[HEADER_LEN + 10] ^= 0xFF;
    assert!(dec.unseal(&tampered).is_err());

    let good = enc.seal(ContentType::ApplicationData, b"secret").unwrap();
    assert!(dec.unseal(&good).is_err());
}

#[test]
fn seq_exhaustion_fails_closed() {
    let key = vec![0x33u8; 32];
    let mut enc = Tls12RecordCrypto::new(Aead::ChaCha20Poly1305, key, vec![0xAB; 12]).unwrap();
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
        let mut enc = Tls12RecordCrypto::new(aead, key, vec![0; 4]).unwrap();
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
    let mut crypto = Tls12RecordCrypto::new(Aead::Aes128Gcm, vec![0x11; 16], vec![0; 4]).unwrap();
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
fn ske_roundtrip() {
    let params = ecdh_params(X25519, &[9u8; 32]);
    let body = server_key_exchange(&params, 0x0403, &[0xAAu8; 70]);
    let (g, pubk, pbytes, scheme, sig) = parse_server_key_exchange(&body).unwrap();
    assert_eq!(g, X25519);
    assert_eq!(pubk, vec![9u8; 32]);
    assert_eq!(pbytes, params);
    assert_eq!(scheme, 0x0403);
    assert_eq!(sig, vec![0xAAu8; 70]);
}

#[test]
fn certificate_roundtrip() {
    let chain = vec![vec![1u8, 2, 3], vec![4u8, 5]];
    let body = certificate(&chain);
    let list = crate::cert::CertificateList::tls12(&body).unwrap();
    assert_eq!(list.iter().collect::<Vec<_>>(), chain);

    let mut trailing = body;
    trailing.push(0);
    assert!(crate::cert::CertificateList::tls12(&trailing).is_err());
}

#[test]
fn certificate_request_parsing_and_acceptance() {
    let encode = |types: &[u8], algorithms: &[u16], names: &[&[u8]]| {
        let mut w = Writer::new();
        w.vec8(|w| w.bytes(types));
        w.vec16(|w| algorithms.iter().for_each(|scheme| w.u16(*scheme)));
        w.vec16(|w| names.iter().for_each(|name| w.vec16(|w| w.bytes(name))));
        w.buf
    };
    let request = parse_certificate_request(&encode(
        &[CERT_TYPE_ECDSA_SIGN],
        &[0x0403, 0x0804],
        &[b"dn"],
    ))
    .unwrap();
    assert!(request.accepts(0x0403));
    assert!(
        !request.accepts(0x0804),
        "RSA 키는 rsa_sign 종류가 있어야 받아 줍니다"
    );
    assert!(
        !request.accepts(0x0503),
        "알리지 않은 서명 방식은 받아 주지 않습니다"
    );

    assert!(parse_certificate_request(&encode(&[], &[0x0403], &[])).is_err());
    assert!(parse_certificate_request(&encode(&[64], &[], &[])).is_err());
    assert!(parse_certificate_request(&encode(&[64], &[0x0403], &[b""])).is_err());
    let mut trailing = encode(&[64], &[0x0403], &[]);
    trailing.push(0);
    assert!(parse_certificate_request(&trailing).is_err());
}

#[test]
fn cke_roundtrip() {
    let body = client_key_exchange(&[0x04u8; 65]);
    assert_eq!(parse_client_key_exchange(&body).unwrap(), vec![0x04u8; 65]);
    let mut trailing = body;
    trailing.push(0);
    assert!(parse_client_key_exchange(&trailing).is_err());
    assert!(parse_client_key_exchange(&[0]).is_err());
}
