use super::*;
use crate::Provider;

fn now() -> u32 {
    crate::unix_now()
}

#[test]
fn a_certificate_verifies_only_under_its_provider_key_and_window() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let cert = provider.cert_bytes();
    let pk = provider.provider_public_key();
    let parsed = Certificate::verify(&cert, &pk, now()).expect("유효한 인증서");
    assert_eq!(parsed.resolver_pk, provider.resolver_pk);
    assert_eq!(parsed.client_magic, provider.client_magic);

    let other = Provider::generate("2.dnscrypt-cert.test", 3_600).provider_public_key();
    assert!(
        Certificate::verify(&cert, &other, now()).is_none(),
        "다른 제공자 키"
    );
    assert!(
        Certificate::verify(&cert, &pk, parsed.ts_end + 1).is_none(),
        "만료"
    );
    assert!(
        Certificate::verify(&cert, &pk, parsed.ts_start - 1).is_none(),
        "시작 전"
    );

    let mut tampered = cert.clone();
    tampered[100] ^= 1;
    assert!(
        Certificate::verify(&tampered, &pk, now()).is_none(),
        "서명 밖 변조"
    );
    let mut version = cert.clone();
    version[5] = 1;
    assert!(
        Certificate::verify(&version, &pk, now()).is_none(),
        "es-version 1"
    );
    assert!(
        Certificate::verify(&cert[..123], &pk, now()).is_none(),
        "짧은 인증서"
    );
}

/// A certificate from `provider` with the given serial and window.
fn signed(provider: &Provider, serial: u32, ts_start: u32, ts_end: u32) -> Vec<u8> {
    use ed25519_dalek::Signer;
    let mut signed = provider.resolver_pk.to_vec();
    signed.extend_from_slice(&provider.client_magic);
    for field in [serial, ts_start, ts_end] {
        signed.extend_from_slice(&field.to_be_bytes());
    }
    let mut cert = CERT_MAGIC.to_vec();
    cert.extend_from_slice(&ES_VERSION_XCHACHA.to_be_bytes());
    cert.extend_from_slice(&[0, 0]);
    cert.extend_from_slice(&provider.signing.sign(&signed).to_bytes());
    cert.extend_from_slice(&signed);
    cert
}

#[test]
fn the_highest_valid_serial_wins_and_invalid_ones_are_skipped() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let pk = provider.provider_public_key();
    let at = now();
    let older = signed(&provider, 7, at - 10, at + 3_600);
    let newer = signed(&provider, 8, at - 10, at + 3_600);
    let expired_but_newest = signed(&provider, 9, at - 100, at - 1);
    let backwards = signed(&provider, 10, at + 10, at - 10);
    let garbage = vec![0u8; 124];
    let best = best_certificate(
        [
            older.as_slice(),
            garbage.as_slice(),
            expired_but_newest.as_slice(),
            newer.as_slice(),
            backwards.as_slice(),
        ],
        &pk,
        at,
    )
    .unwrap();
    assert_eq!(best.serial, 8);
    let edge = signed(&provider, 1, at, at + 1);
    assert!(
        Certificate::verify(&edge, &pk, at).is_some(),
        "시작 시각 포함"
    );
    assert!(
        Certificate::verify(&edge, &pk, at + 1).is_some(),
        "끝 시각 포함"
    );
    assert!(best_certificate([garbage.as_slice()], &pk, at).is_none());
}

#[test]
/// The server side of this crate opens what the client seals and the client opens the answer;
/// a response to another nonce is refused.
fn a_sealed_query_round_trips_through_the_server_path() {
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let cert = Certificate::verify(
        &provider.cert_bytes(),
        &provider.provider_public_key(),
        now(),
    )
    .unwrap();
    let session = Session::new(&cert).unwrap();
    let query: &[u8] =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";
    let (packet, nonce) = session.seal(query, 256);
    assert_eq!(packet.len(), 256);
    assert_eq!(session.seal(query, 300).0.len(), 320);
    assert_eq!(
        session.seal(&[0; 200], 256).0.len(),
        320,
        "질의가 크면 늘어남"
    );

    let answer: &[u8] =
        b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01";
    let reply = crate::server::respond(
        &provider,
        &packet,
        "127.0.0.1:5353".parse().unwrap(),
        &crate::testing::Answering::new(|received: &[u8]| {
            assert_eq!(received, query);
            Some(answer.to_vec())
        }),
    )
    .unwrap();
    assert_eq!(session.open(&reply, &nonce).as_deref(), Some(answer));
    let (_, other_nonce) = session.seal(query, 256);
    assert_ne!(other_nonce, nonce);
    assert!(session.open(&reply, &other_nonce).is_none());
}
