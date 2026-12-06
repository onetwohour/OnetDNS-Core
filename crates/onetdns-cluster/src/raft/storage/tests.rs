use super::*;
use std::fs;
use std::io::Write;

use sha2::Digest;

use crate::raft::{Config, Msg, Output};

#[test]
fn stable_state_roundtrip_and_checksum() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"persisted".to_vec()).unwrap();
    node.mark_applied(1, 1).unwrap();
    node.mark_applied(2, 2).unwrap();
    drop(node);
    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 2);
    assert_eq!(restored.last_applied(), 2);
    let mut bytes = fs::read(&path).unwrap();
    bytes[20] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(RaftNode::new_persistent(1, vec![1], Config::default(), path).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn state_and_log_files_are_readable_only_by_the_owner() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-access-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"persisted".to_vec()).unwrap();
    drop(node);
    for file in [path.clone(), wal_path(&path)] {
        #[cfg(windows)]
        assert_eq!(
            onetdns_core::fs::access_rules(&file).unwrap(),
            onetdns_core::fs::private_rules(&file).unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", file.display());
        }
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn boot_session_is_monotonic_and_survives_restart() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-boot-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    let first = node.next_boot_session().unwrap();
    drop(node);
    let mut restored =
        RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    let second = restored.next_boot_session().unwrap();

    assert!(
        second > first,
        "재시작 후 세션 카운터는 반드시 증가: {first} -> {second}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn commit_only_progress_is_recovered_from_the_leader_after_restart() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-commit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node =
        RaftNode::new_persistent(1, vec![1, 2], Config::default(), path.clone()).unwrap();
    let append = Msg::AppendEntries {
        term: 1,
        leader: 2,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![LogEntry {
            term: 1,
            index: 1,
            data: b"change".to_vec(),
        }],
        leader_commit: 0,
    };
    assert!(matches!(
        node.step(2, append).as_slice(),
        [Output {
            msg: Msg::AppendEntriesResp { success: true, .. },
            ..
        }]
    ));
    let commit = Msg::AppendEntries {
        term: 1,
        leader: 2,
        prev_log_index: 1,
        prev_log_term: 1,
        entries: Vec::new(),
        leader_commit: 1,
    };
    node.step(2, commit.clone());
    assert_eq!(node.commit_index(), 1);
    drop(node);

    let mut restored =
        RaftNode::new_persistent(1, vec![1, 2], Config::default(), path.clone()).unwrap();
    assert_eq!(
        restored.last_index(),
        1,
        "ACK한 로그는 재시작 후에도 남는다"
    );
    assert_eq!(restored.commit_index(), 0, "commit-only 진전은 재통지된다");
    restored.step(2, commit);
    assert_eq!(restored.next_committed(1)[0].data, b"change");
    restored.mark_applied(1, 1).unwrap();
    drop(restored);

    let applied = RaftNode::new_persistent(1, vec![1, 2], Config::default(), path.clone()).unwrap();
    assert_eq!(applied.commit_index(), 1);
    assert_eq!(applied.last_applied(), 1);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn wal_appends_without_rewriting_base() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-wal-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"one".to_vec()).unwrap();
    let base_snapshot = fs::read(&path).unwrap();
    let wal = wal_path(&path);
    let wal_before = fs::metadata(&wal).unwrap().len();
    node.propose(b"two".to_vec()).unwrap();
    assert_eq!(
        fs::read(&path).unwrap(),
        base_snapshot,
        "append 경로는 베이스를 재기록하지 않는다"
    );
    assert!(fs::metadata(&wal).unwrap().len() > wal_before);
    drop(node);
    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 3);
    assert_eq!(restored.commit_index(), 3);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn wal_replays_conflict_truncation() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-conflict-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node =
        RaftNode::new_persistent(1, vec![1, 2, 3], Config::default(), path.clone()).unwrap();
    node.step(
        2,
        Msg::AppendEntries {
            term: 1,
            leader: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![LogEntry {
                term: 1,
                index: 1,
                data: b"old".to_vec(),
            }],
            leader_commit: 0,
        },
    );
    node.step(
        3,
        Msg::AppendEntries {
            term: 2,
            leader: 3,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![LogEntry {
                term: 2,
                index: 1,
                data: b"new".to_vec(),
            }],
            leader_commit: 1,
        },
    );
    drop(node);
    let mut restored = RaftNode::new_persistent(1, vec![1, 2, 3], Config::default(), path).unwrap();
    assert_eq!(restored.last_index(), 1);
    let committed = restored.next_committed(8);
    assert_eq!(committed.len(), 1);
    assert_eq!(
        committed[0].data, b"new",
        "충돌로 덮인 항목이 재생돼야 한다"
    );
    restored.mark_applied(1, 1).unwrap();
    assert!(restored.next_committed(8).is_empty());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn wal_compacts_when_over_budget() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-compact-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    let big = vec![0xAB_u8; 200 * 1024];
    for _ in 0..25 {
        node.propose(big.clone()).unwrap();
    }
    let wal_len = fs::metadata(wal_path(&path)).unwrap().len();
    assert!(
        wal_len <= MAX_WAL_BYTES as u64,
        "컴팩션이 WAL을 상한 아래로 유지해야 한다: {wal_len}"
    );
    drop(node);
    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 26);
    assert_eq!(restored.commit_index(), 26);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn stale_wal_from_interrupted_compaction_is_discarded() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-stale-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"a".to_vec()).unwrap();
    node.propose(b"b".to_vec()).unwrap();
    drop(node);

    let loaded = load_state(&path).unwrap();
    store_state(&path, &loaded.state.view()).unwrap();
    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 3, "베이스가 상위집합이므로 무손실");
    assert_eq!(restored.commit_index(), 3);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn torn_wal_tail_is_ignored_and_repaired() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-torn-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"a".to_vec()).unwrap();
    node.propose(b"b".to_vec()).unwrap();
    let torn_frame = encode_wal_frame(&node.stable_view(), node.log.len()).unwrap();
    drop(node);

    let mut wal_file = OpenOptions::new()
        .append(true)
        .open(wal_path(&path))
        .unwrap();
    wal_file.write_all(&torn_frame[..10]).unwrap();
    drop(wal_file);
    let mut restored =
        RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 3, "잘린 끝부분은 무시된다");
    for _ in 0..20 {
        restored.tick();
    }
    restored.propose(b"c".to_vec()).unwrap();
    drop(restored);
    let after = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(
        after.last_index(),
        5,
        "끝부분 절단 복구 후 append가 이어진다"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn corrupted_wal_frame_before_a_valid_frame_is_rejected() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-wal-corrupt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"first".to_vec()).unwrap();
    node.propose(b"second".to_vec()).unwrap();
    drop(node);

    let wal = wal_path(&path);
    let mut bytes = fs::read(&wal).unwrap();
    let body_len = u32::from_be_bytes(
        bytes[WAL_HEADER_LEN..WAL_HEADER_LEN + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let first_frame_end = WAL_HEADER_LEN + 4 + body_len + 32;
    assert!(
        first_frame_end < bytes.len(),
        "뒤에 유효한 프레임이 필요하다"
    );
    bytes[WAL_HEADER_LEN + 4] ^= 1;
    fs::write(&wal, bytes).unwrap();

    let error = match RaftNode::new_persistent(1, vec![1], Config::default(), path) {
        Ok(_) => panic!("중간 WAL 손상을 잘린 끝부분처럼 무시하면 안 된다"),
        Err(error) => error,
    };
    assert!(error.contains("middle Raft WAL frame"), "{error}");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn non_current_state_version_is_rejected() {
    let state = StableState {
        current_term: 7,
        voted_for: Some(2),
        log: vec![LogEntry {
            term: 7,
            index: 1,
            data: b"entry".to_vec(),
        }],
        commit_index: 1,
        last_applied: 1,
        boot_counter: 0,
        snapshot: None,
    };
    let mut bytes = encode_state(&state.view()).unwrap();

    bytes.truncate(bytes.len() - 32);
    bytes[STATE_MAGIC.len() - 1] = 2;
    let digest = Sha256::digest(&bytes);
    bytes.extend_from_slice(&digest);
    assert!(decode_state(&bytes).is_err());
}
