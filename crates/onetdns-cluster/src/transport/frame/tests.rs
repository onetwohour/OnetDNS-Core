use super::*;
use chacha20poly1305::aead::Aead;
use ed25519_dalek::{Signature, Verifier};

use crate::raft::Msg;
use crate::transport::encode_msg;
use crate::transport::testing::TEST_VERSION;

#[test]
/// Senders must not copy the AEAD and private key bytes once per node.
fn frame_sealer_shares_cipher_and_signing_key() {
    let cipher = Arc::new(raft_cipher(&[7u8; 32]).unwrap());
    let signing = Arc::new(SigningKey::from_bytes(&[5u8; 32]));
    let sealer =
        FrameSealer::new(cipher.clone(), signing.clone(), [3u8; 32], 77, TEST_VERSION).unwrap();

    assert!(Arc::ptr_eq(&cipher, &sealer.cipher));
    assert!(Arc::ptr_eq(&signing, &sealer.signing_key));
}

#[test]
fn raft_frame_encrypts_and_authenticates_payload() {
    let secret = [7u8; 32];
    let signing = SigningKey::from_bytes(&[5u8; 32]);
    let verifying = signing.verifying_key();
    let sealer = FrameSealer::new(
        Arc::new(raft_cipher(&secret).unwrap()),
        Arc::new(signing),
        [3u8; 32],
        77,
        TEST_VERSION,
    )
    .unwrap();
    let message = encode_msg(&Msg::RequestVoteResp {
        term: 3,
        granted: true,
    });
    let framed = sealer.frame(9, 10, &message).unwrap();
    assert!(!framed
        .windows(message.len())
        .any(|window| window == message));
    assert!(
        !framed
            .windows(TEST_VERSION.len())
            .any(|window| window == TEST_VERSION.as_bytes()),
        "제품 버전은 봉한 본문 안에만 있어야 합니다"
    );

    let length = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
    assert_eq!(length, framed.len() - 4);
    let body = &framed[4..];
    assert_eq!(body[0], RAFT_FRAME_VERSION);
    let sender: [u8; 8] = body[1..9].try_into().unwrap();
    let receiver: [u8; 8] = body[9..17].try_into().unwrap();
    assert_eq!(u64::from_be_bytes(sender), 9);
    assert_eq!(u64::from_be_bytes(receiver), 10);
    let nonce: [u8; RAFT_NONCE_LEN] = body[17..17 + RAFT_NONCE_LEN].try_into().unwrap();

    let sig_start = body.len() - RAFT_SIG_LEN;
    let sig: [u8; RAFT_SIG_LEN] = body[sig_start..].try_into().unwrap();
    let mut signature_input = Vec::from([3u8; 32]);
    signature_input.extend_from_slice(&body[..sig_start]);
    verifying
        .verify(&signature_input, &Signature::from_bytes(&sig))
        .expect("노드 서명이 유효해야");

    let header_end = 17 + RAFT_NONCE_LEN;
    let aad = frame_aad(&[3u8; 32], &body[..header_end]);
    let cipher = raft_cipher(&secret).unwrap();
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &body[header_end..sig_start],
                aad: &aad,
            },
        )
        .unwrap();
    assert_eq!(usize::from(plain[0]), TEST_VERSION.len());
    assert_eq!(
        split_versioned(&plain),
        Some((TEST_VERSION, message.as_slice()))
    );
}

#[test]
fn versioned_plaintext_rejects_malformed_versions() {
    assert_eq!(
        split_versioned(b"\x051.0.0rest"),
        Some(("1.0.0", &b"rest"[..]))
    );
    assert_eq!(split_versioned(b"\x051.0.0"), Some(("1.0.0", &b""[..])));
    assert_eq!(split_versioned(&[]), None);
    assert_eq!(split_versioned(&[0, 1, 2]), None, "빈 버전");
    assert_eq!(split_versioned(b"\x051.0."), None, "잘린 버전");
    assert_eq!(split_versioned(b"\x031 0rest"), None, "공백");
    assert_eq!(split_versioned(b"\x031\n0rest"), None, "제어 문자");
    assert_eq!(
        split_versioned(&[2, 0xc3, 0xa9, 1]),
        None,
        "ASCII 밖의 글자"
    );
    let mut longest = vec![64u8];
    longest.extend([b'1'; 64]);
    assert!(split_versioned(&longest).is_some());
    let mut long = vec![65u8];
    long.extend([b'1'; 65]);
    assert_eq!(split_versioned(&long), None, "64바이트를 넘는 버전");
}

#[test]
fn raft_frame_signature_rejects_impersonation() {
    let secret = [7u8; 32];
    let attacker = SigningKey::from_bytes(&[1u8; 32]);
    let victim_vk = SigningKey::from_bytes(&[2u8; 32]).verifying_key();

    let sealer = FrameSealer::new(
        Arc::new(raft_cipher(&secret).unwrap()),
        Arc::new(attacker),
        [3u8; 32],
        77,
        TEST_VERSION,
    )
    .unwrap();
    let framed = sealer
        .frame(
            9,
            10,
            &encode_msg(&Msg::RequestVoteResp {
                term: 1,
                granted: true,
            }),
        )
        .unwrap();
    let body = &framed[4..];
    let sig_start = body.len() - RAFT_SIG_LEN;
    let sig: [u8; RAFT_SIG_LEN] = body[sig_start..].try_into().unwrap();

    let mut signature_input = Vec::from([3u8; 32]);
    signature_input.extend_from_slice(&body[..sig_start]);
    assert!(victim_vk
        .verify(&signature_input, &Signature::from_bytes(&sig))
        .is_err());
}

#[test]
fn session_ids_preserve_the_epoch_and_randomize_the_suffix() {
    let first = new_session_id(0x0102_0304_0506_0708).expect("OS CSPRNG");
    let second = new_session_id(0x1112_1314_1516_1718).expect("OS CSPRNG");

    assert_eq!(&first[..8], &0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(&second[..8], &0x1112_1314_1516_1718u64.to_be_bytes());
    assert_ne!(&first[8..], &second[8..]);
}

#[test]
/// Wrapping around would let earlier frames be reused.
fn frame_seq_exhaustion_is_permanent() {
    let sealer = FrameSealer::new(
        Arc::new(raft_cipher(&[7u8; 32]).unwrap()),
        Arc::new(SigningKey::from_bytes(&[5u8; 32])),
        [3u8; 32],
        77,
        TEST_VERSION,
    )
    .unwrap();
    sealer.sequence.store(u64::MAX, Ordering::Relaxed);

    assert!(sealer.frame(1, 2, b"x").is_none());
    assert!(sealer.frame(1, 2, b"x").is_none());
}

#[test]
fn frame_signature_binds_destination_and_cluster_context() {
    let secret = [7u8; 32];
    let signing = SigningKey::from_bytes(&[5u8; 32]);
    let verifying = signing.verifying_key();
    let sealer = FrameSealer::new(
        Arc::new(raft_cipher(&secret).unwrap()),
        Arc::new(signing),
        [3u8; 32],
        77,
        TEST_VERSION,
    )
    .unwrap();
    let mut framed = sealer.frame(9, 10, b"message").unwrap();

    framed[4 + 9 + 7] ^= 1;
    let body = &framed[4..];
    let sig_start = body.len() - RAFT_SIG_LEN;
    let sig: [u8; RAFT_SIG_LEN] = body[sig_start..].try_into().unwrap();
    let mut signature_input = Vec::from([3u8; 32]);
    signature_input.extend_from_slice(&body[..sig_start]);
    assert!(verifying
        .verify(&signature_input, &Signature::from_bytes(&sig))
        .is_err());

    let original = sealer.frame(9, 10, b"message2").unwrap();
    let body = &original[4..];
    let sig_start = body.len() - RAFT_SIG_LEN;
    let sig: [u8; RAFT_SIG_LEN] = body[sig_start..].try_into().unwrap();
    let mut wrong_context = Vec::from([4u8; 32]);
    wrong_context.extend_from_slice(&body[..sig_start]);
    assert!(verifying
        .verify(&wrong_context, &Signature::from_bytes(&sig))
        .is_err());
}
