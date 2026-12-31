use super::*;

fn replay_nonce(session: u128, sequence: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..16].copy_from_slice(&session.to_be_bytes());
    nonce[16..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

#[test]
fn only_a_later_frame_of_the_same_or_a_later_session_is_taken() {
    let mut replay = ReplayCache::default();
    assert!(replay.accept(1, replay_nonce(10, 10)));
    assert!(!replay.accept(1, replay_nonce(10, 10)));
    assert!(replay.accept(1, replay_nonce(10, 12)));
    assert!(!replay.accept(1, replay_nonce(10, 11)));
    assert!(replay.accept(1, replay_nonce(11, 0)), "새 세션 epoch 허용");
    assert!(
        !replay.accept(1, replay_nonce(10, u64::MAX)),
        "과거 세션 복귀 거부"
    );
    assert!(replay.accept(2, replay_nonce(10, 10)), "노드마다 따로 셈");
}
