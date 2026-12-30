use super::*;
use std::ops::Range;

const HYBRIDS: [u16; 3] = [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024];

fn ecdh_roundtrip(group: u16, sa: &[u8], sb: &[u8]) {
    let a = KeyExchange::from_seed(group, sa).unwrap();
    let b = KeyExchange::from_seed(group, sb).unwrap();
    let s1 = a.shared_secret(&b.public_bytes()).unwrap();
    let s2 = b.shared_secret(&a.public_bytes()).unwrap();
    assert_eq!(s1, s2, "양방향 공유 비밀 일치");
    assert_eq!(s1.len(), 32);
    assert_eq!(a.group(), group);
}

/// The ML-KEM half's place in a share or secret of `len` bytes.
fn kem_half(group: u16, len: usize, kem_len: usize) -> Range<usize> {
    if group == X25519MLKEM768 {
        0..kem_len
    } else {
        len - kem_len..len
    }
}

/// The encapsulation key, ciphertext and secret ml-kem makes from the seeds the hybrid tests
/// use, without `KeyExchange`.
fn ml_kem_halves(group: u16) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let seed = ml_kem::Seed::from([0x11; ML_KEM_SEED_LEN]);
    let m = B32::from([0x22; ML_KEM_RANDOMNESS_LEN]);
    if group == SECP384R1MLKEM1024 {
        let key = ml_kem_1024::DecapsulationKey::from_seed(seed);
        let (ciphertext, secret) = key.encapsulation_key().encapsulate_deterministic(&m);
        let key = key.encapsulation_key().to_bytes();
        (key.to_vec(), ciphertext.to_vec(), secret.to_vec())
    } else {
        let key = ml_kem_768::DecapsulationKey::from_seed(seed);
        let (ciphertext, secret) = key.encapsulation_key().encapsulate_deterministic(&m);
        let key = key.encapsulation_key().to_bytes();
        (key.to_vec(), ciphertext.to_vec(), secret.to_vec())
    }
}

#[test]
fn x25519_rejects_low_order_points() {
    let a = KeyExchange::from_seed(X25519, &[7u8; 32]).unwrap();

    let all_zero = [0u8; 32];
    let one = {
        let mut p = [0u8; 32];
        p[0] = 1;
        p
    };
    assert!(a.shared_secret(&all_zero).is_none(), "0 point 거부");
    assert!(a.shared_secret(&one).is_none(), "order-1 point 거부");
}

#[test]
fn x25519_ecdh() {
    ecdh_roundtrip(X25519, &[1u8; 32], &[2u8; 32]);

    assert_eq!(
        KeyExchange::from_seed(X25519, &[3u8; 32])
            .unwrap()
            .public_bytes()
            .len(),
        32
    );
}

#[test]
fn p256_ecdh() {
    ecdh_roundtrip(SECP256R1, &[0x42u8; 32], &[0x37u8; 32]);

    let pk = KeyExchange::from_seed(SECP256R1, &[5u8; 32])
        .unwrap()
        .public_bytes();
    assert_eq!(pk.len(), 65);
    assert_eq!(pk[0], 0x04);
}

#[test]
/// A seed above the group order is reduced, not refused, so no handshake fails on it.
fn nist_curve_seeds_above_the_order_make_keys() {
    let seed = [0xff; SEED_LEN];
    for group in [SECP256R1, SECP256R1MLKEM768, SECP384R1MLKEM1024] {
        let peer = KeyExchange::from_seed(group, &[0x42; SEED_LEN])
            .unwrap()
            .public_bytes();
        assert!(
            KeyExchange::from_seed(group, &seed).is_some(),
            "{group:#06x}"
        );
        assert!(
            KeyExchange::respond(group, &peer, &seed).is_some(),
            "{group:#06x}"
        );
    }
}

#[test]
/// Share and secret lengths follow RFC 10024, and the ML-KEM half sits where it puts it: first
/// in X25519MLKEM768, last in the others.
fn hybrids_agree_and_order_their_halves() {
    for (group, client_len, server_len, secret_len) in [
        (X25519MLKEM768, 1216, 1120, 64),
        (SECP256R1MLKEM768, 1249, 1153, 64),
        (SECP384R1MLKEM1024, 1665, 1665, 80),
    ] {
        let client = KeyExchange::from_seed(group, &[0x11; SEED_LEN]).unwrap();
        let share = client.public_bytes();
        let (reply, secret) = KeyExchange::respond(group, &share, &[0x22; SEED_LEN]).unwrap();
        assert_eq!(
            (share.len(), reply.len(), secret.len()),
            (client_len, server_len, secret_len),
            "{group:#06x}"
        );
        assert_eq!(client.shared_secret(&reply), Some(secret.clone()));

        let (key, ciphertext, kem_secret) = ml_kem_halves(group);
        assert_eq!(share[kem_half(group, share.len(), key.len())], key);
        assert_eq!(
            reply[kem_half(group, reply.len(), ciphertext.len())],
            ciphertext
        );
        assert_eq!(secret[kem_half(group, secret.len(), 32)], kem_secret);
    }
}

#[test]
fn hybrids_reject_malformed_shares() {
    for group in HYBRIDS {
        let client = KeyExchange::from_seed(group, &[0x11; SEED_LEN]).unwrap();
        let share = client.public_bytes();
        let seed = [0x22; SEED_LEN];
        let respond = |share: &[u8]| KeyExchange::respond(group, share, &seed);
        let (key, ciphertext, _) = ml_kem_halves(group);
        let key_half = kem_half(group, share.len(), key.len());
        let curve_half = if key_half.start == 0 {
            key_half.end..share.len()
        } else {
            0..key_half.start
        };

        assert!(respond(&share[1..]).is_none(), "{group:#06x} 짧은 키 공유");
        let mut no_curve = share.clone();
        no_curve[curve_half.clone()].fill(0);
        assert!(respond(&no_curve).is_none(), "{group:#06x} 곡선 절반이 0");
        let mut unreduced = share.clone();
        unreduced[key_half.start..key_half.end - 32].fill(0xff);
        assert!(
            respond(&unreduced).is_none(),
            "{group:#06x} q 이상인 계수가 든 캡슐화 키는 거부해야 합니다"
        );

        let (reply, _) = respond(&share).unwrap();
        assert!(client.shared_secret(&reply[1..]).is_none());
        let mut reply_no_curve = reply.clone();
        let kem_in_reply = kem_half(group, reply.len(), ciphertext.len());
        let reply_curve = if kem_in_reply.start == 0 {
            kem_in_reply.end..reply.len()
        } else {
            0..kem_in_reply.start
        };
        reply_no_curve[reply_curve].fill(0);
        assert!(client.shared_secret(&reply_no_curve).is_none());
    }
}

#[test]
fn unknown_group_none() {
    assert!(KeyExchange::from_seed(0x9999, &[0u8; 32]).is_none());
}

#[test]
fn p256_rejects_compressed_points() {
    let a = KeyExchange::from_seed(SECP256R1, &[0x42u8; 32]).unwrap();
    let b = p256::SecretKey::from_slice(&[0x37u8; 32]).unwrap();
    let compressed = b.public_key().to_sec1_point(true);
    assert_eq!(compressed.as_bytes().len(), 33);
    assert!(
        a.shared_secret(compressed.as_bytes()).is_none(),
        "압축한 점은 받지 않아야 합니다"
    );
    let uncompressed = b.public_key().to_sec1_point(false);
    assert!(a.shared_secret(uncompressed.as_bytes()).is_some());
}
