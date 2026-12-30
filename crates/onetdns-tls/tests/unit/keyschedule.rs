use super::*;
use crate::handshake::HandshakeType;

fn hx(s: &str) -> Vec<u8> {
    onetdns_core::from_hex(s).unwrap()
}

#[test]
fn rfc5869_hkdf_sha256_vector() {
    let ikm = vec![0x0b; 22];
    let salt = hx("000102030405060708090a0b0c");
    let info = hx("f0f1f2f3f4f5f6f7f8f9");
    let prk = hkdf_extract(Hash::Sha256, &salt, &ikm);
    assert_eq!(
        prk,
        hx("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
    );
    let okm = hkdf_expand(Hash::Sha256, &prk, &info, 42);
    assert_eq!(
        okm,
        hx("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    );
}

#[test]
fn expand_label_info_layout() {
    let secret = vec![0xABu8; 32];
    let got = hkdf_expand_label(Hash::Sha256, &secret, "key", &[], 4);
    let mut info = Vec::new();
    info.extend_from_slice(&4u16.to_be_bytes());
    let full = b"tls13 key";
    info.push(full.len() as u8);
    info.extend_from_slice(full);
    info.push(0);
    let expect = hkdf_expand(Hash::Sha256, &secret, &info, 4);
    assert_eq!(got, expect);
    assert_eq!(got.len(), 4);
}

#[test]
fn key_schedule_progression_deterministic() {
    let hash = Hash::Sha256;
    let mut ks = KeySchedule::new(hash);
    let early = ks.current_secret().to_vec();
    assert_eq!(early.len(), 32);

    ks.enter_handshake(&[0x07; 32]);
    let hs_secret = ks.current_secret().to_vec();
    assert_ne!(hs_secret, early);

    let th = hash.digest(b"transcript-up-to-serverhello");
    let chs = ks.client_handshake_traffic_secret(&th);
    let shs = ks.server_handshake_traffic_secret(&th);
    assert_eq!(chs.len(), 32);
    assert_ne!(chs, shs);

    let (key, iv) = traffic_keys(hash, &chs, 16);
    assert_eq!(key.len(), 16);
    assert_eq!(iv.len(), 12);

    let fk = finished_key(hash, &shs);
    let vd1 = finished_verify_data(hash, &fk, &th);
    let vd2 = finished_verify_data(hash, &fk, &th);
    assert_eq!(vd1, vd2);
    assert_eq!(vd1.len(), 32);

    let vd3 = finished_verify_data(hash, &fk, &hash.digest(b"other"));
    assert_ne!(vd1, vd3);

    ks.enter_master();
    let cap = ks.client_application_traffic_secret(&th);
    assert_eq!(cap.len(), 32);
    assert_ne!(cap, chs);
}

#[test]
/// After a HelloRetryRequest RFC 8446 puts the hash of the first hello, as a message_hash message,
/// where the hello was.
fn a_retry_replaces_the_first_hello_with_its_hash() {
    let message = |kind, body: &[u8]| HandshakeMsg::new(kind, body.to_vec());
    let first = message(HandshakeType::ClientHello, b"first hello");
    let retry = message(HandshakeType::ServerHello, b"retry");
    for hash in [Hash::Sha256, Hash::Sha384] {
        let mut transcript = Transcript::new(hash);
        transcript.add(&first);
        assert_eq!(transcript.hash(), hash.digest(&first.encode()));
        transcript.replace_with_message_hash();
        transcript.add(&retry);
        let replaced = [254, 0, 0, hash.len() as u8];
        let whole = [
            &replaced[..],
            &hash.digest(&first.encode()),
            &retry.encode(),
        ];
        assert_eq!(transcript.hash(), hash.digest(&whole.concat()));
    }
}

#[test]
fn suite_params_lookup() {
    assert_eq!(
        suite_params(consts::TLS_AES_128_GCM_SHA256),
        Some((Hash::Sha256, 16))
    );
    assert_eq!(
        suite_params(consts::TLS_AES_256_GCM_SHA384),
        Some((Hash::Sha384, 32))
    );
    assert_eq!(
        suite_params(consts::TLS_CHACHA20_POLY1305_SHA256),
        Some((Hash::Sha256, 32))
    );
    assert_eq!(suite_params(0x0000), None);
}
