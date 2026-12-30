use super::*;

fn replay_nonce(session: u128, sequence: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..16].copy_from_slice(&session.to_be_bytes());
    nonce[16..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

#[test]
fn replay_window_rejects_duplicates_old_sessions_and_evicted_sequences() {
    let mut replay = ReplayCache::default();
    assert!(replay.accept(1, replay_nonce(10, 10)));
    assert!(!replay.accept(1, replay_nonce(10, 10)));
    assert!(replay.accept(1, replay_nonce(10, 12)));
    assert!(
        replay.accept(1, replay_nonce(10, 11)),
        "윈도 안의 순서 뒤바뀜은 1회 허용"
    );
    assert!(!replay.accept(1, replay_nonce(10, 11)));
    assert!(replay.accept(1, replay_nonce(11, 0)), "새 세션 epoch 허용");
    assert!(
        !replay.accept(1, replay_nonce(10, u64::MAX)),
        "과거 세션 복귀 거부"
    );
    assert!(replay.accept(2, replay_nonce(10, 10)), "peer별 독립 윈도");

    assert!(replay.accept(3, replay_nonce(20, REPLAY_WINDOW_BITS + 5)));
    assert!(
        !replay.accept(3, replay_nonce(20, 0)),
        "윈도 밖 sequence 거부"
    );
}
