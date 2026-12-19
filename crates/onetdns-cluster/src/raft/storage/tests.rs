use super::*;
use std::fs;
use std::io::Write;

use sha2::Digest;

use crate::raft::bytes::{encoded_len, MUST_UNDERSTAND};
use crate::raft::log::Log;
use crate::raft::{Config, Msg, Output, TEST_MAX_ENTRY_BYTES};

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
    assert_eq!(restored.next_committed()[0].data, b"change");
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
    let committed = restored.next_committed();
    assert_eq!(committed.len(), 1);
    assert_eq!(
        committed[0].data, b"new",
        "충돌로 덮인 항목이 재생돼야 한다"
    );
    restored.mark_applied(1, 1).unwrap();
    assert!(restored.next_committed().is_empty());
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

    let interrupted =
        RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    interrupted.store_state(&path).unwrap();
    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 3, "베이스가 상위집합이므로 무손실");
    assert_eq!(restored.commit_index(), 3);
    let _ = fs::remove_dir_all(dir);
}

#[test]
/// A crash before the sync leaves the last frame short, or its room in the file unwritten.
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
    let frame = node.encode_wal_frame().unwrap();
    let mut last_index = node.last_index();
    drop(node);

    let unwritten = vec![0; frame.len()];
    let half_written = [&frame[..frame.len() / 2], &unwritten[frame.len() / 2..]].concat();
    for tail in [frame[..10].to_vec(), half_written, unwritten] {
        let mut wal_file = OpenOptions::new()
            .append(true)
            .open(wal_path(&path))
            .unwrap();
        wal_file.write_all(&tail).unwrap();
        drop(wal_file);
        let mut restored =
            RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
        assert_eq!(restored.last_index(), last_index, "쓰다 만 끝은 무시된다");
        for _ in 0..20 {
            restored.tick();
        }
        last_index = restored.propose(b"c".to_vec()).unwrap();
        drop(restored);
        let after = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
        assert_eq!(after.last_index(), last_index, "잘라 낸 자리에 이어 쓴다");
    }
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
    let mut bytes = RaftNode::new(1, vec![1], Config::default())
        .encode_state()
        .unwrap();
    let sealed = |bytes: &[u8]| [bytes, &Sha256::digest(bytes)].concat();
    assert!(decode_state(&sealed(&bytes), TEST_MAX_ENTRY_BYTES).is_ok());
    bytes[STATE_MAGIC.len() - 1] = 2;
    assert!(decode_state(&sealed(&bytes), TEST_MAX_ENTRY_BYTES).is_err());
}

#[test]
/// What a later release adds after the fixed fields.
fn later_values_are_skipped_unless_marked_must_understand() {
    let state = RaftNode::new(1, vec![1], Config::default())
        .encode_state()
        .unwrap();
    let frame = [
        [0; PROGRESS_LEN].as_slice(),
        &0u64.to_be_bytes(),
        &0u32.to_be_bytes(),
    ]
    .concat();
    let later = |bytes: &[u8], kind: u64| {
        let mut bytes = bytes.to_vec();
        put_u64(&mut bytes, kind);
        put_bytes(&mut bytes, b"later");
        bytes
    };
    let sealed = |bytes: &[u8]| [bytes, &Sha256::digest(bytes)].concat();
    let read_state = |bytes: &[u8]| decode_state(&sealed(bytes), TEST_MAX_ENTRY_BYTES);
    let read_frame =
        |bytes: &[u8]| apply_wal_frame(&mut StableState::default(), bytes, TEST_MAX_ENTRY_BYTES);

    assert!(read_state(&later(&state, 7)).is_ok());
    assert!(read_frame(&later(&frame, 7)).is_ok());
    for (name, error) in [
        (
            "상태 파일",
            read_state(&later(&state, MUST_UNDERSTAND | 7)).err(),
        ),
        (
            "WAL 프레임",
            read_frame(&later(&frame, MUST_UNDERSTAND | 7)).err(),
        ),
    ] {
        let error = error.unwrap_or_else(|| panic!("{name}: 꼭 알아야 하는 값을 건너뛰었습니다"));
        assert!(error.contains("later release"), "{name}: {error}");
    }
    assert!(read_state(&[&state, [0; 7].as_slice()].concat()).is_err());
    assert!(read_frame(&[&frame, [0; 7].as_slice()].concat()).is_err());
}

#[test]
/// A node reads back only the entries its own limit admits, from the WAL and from the state file.
fn stored_entries_over_the_limit_are_refused() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-entry-limit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let start = |max| RaftNode::new_persistent(1, vec![1], Config::new(max), path.clone());
    let mut node = start(64).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(vec![1; 64]).unwrap();
    drop(node);
    assert_eq!(start(64).unwrap().last_index(), 2);
    let Err(error) = start(63) else {
        panic!("WAL 에 남은 긴 항목을 받아들이면 안 됩니다");
    };
    assert!(error.contains("WAL"), "{error}");
    let _ = fs::remove_dir_all(dir);

    let mut node = RaftNode::new(1, vec![1], Config::new(64));
    node.log = Log::stored(vec![LogEntry {
        term: 1,
        index: 1,
        data: vec![1; 64],
    }]);
    let bytes = node.encode_state().unwrap();
    let sealed = [bytes.as_slice(), &Sha256::digest(&bytes)].concat();
    assert!(decode_state(&sealed, 64).is_ok());
    assert!(
        decode_state(&sealed, 63).is_err(),
        "상태 파일의 긴 항목을 받아들이면 안 됩니다"
    );
}

#[test]
/// A release reads the files an earlier one wrote.
fn state_and_wal_files_keep_their_format() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-format-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let mut node =
        RaftNode::new_persistent(1, vec![1, 2], Config::default(), path.clone()).unwrap();
    let entry = |index, data: &[u8]| LogEntry {
        term: 3,
        index,
        data: data.to_vec(),
    };
    node.current_term = 3;
    node.voted_for = Some(2);
    node.commit_index = 6;
    node.last_applied = 5;
    node.boot_counter = 9;
    node.snapshot = Some(Snapshot {
        index: 5,
        term: 2,
        data: b"state".to_vec(),
    });
    node.log = Log::stored(vec![entry(6, b"x")]);
    node.rewrite_state = true;
    node.persist().unwrap();
    node.log.push(entry(7, b"yz"));
    node.persist().unwrap();

    let progress = [
        3u64.to_be_bytes().as_slice(),
        &[1],
        &2u64.to_be_bytes(),
        &6u64.to_be_bytes(),
        &5u64.to_be_bytes(),
        &9u64.to_be_bytes(),
    ]
    .concat();
    let mut state = [
        b"ONETRAFT\0\0\0\x01".as_slice(),
        &progress,
        &5u64.to_be_bytes(),
        &2u64.to_be_bytes(),
        &5u32.to_be_bytes(),
        b"state",
        &1u32.to_be_bytes(),
        &3u64.to_be_bytes(),
        &6u64.to_be_bytes(),
        &1u32.to_be_bytes(),
        b"x",
        &1u64.to_be_bytes(),
        &16u32.to_be_bytes(),
        &1u64.to_be_bytes(),
        &2u64.to_be_bytes(),
    ]
    .concat();
    let state_digest = Sha256::digest(&state);
    state.extend_from_slice(&state_digest);
    assert_eq!(fs::read(&path).unwrap(), state);
    assert_eq!(
        state.len(),
        STATE_OVERHEAD + b"state".len() + encoded_len(&node.log[..1]) + 8 + 4 + 2 * 8
    );

    let frame = [
        progress.as_slice(),
        &1u64.to_be_bytes(),
        &1u32.to_be_bytes(),
        &3u64.to_be_bytes(),
        &7u64.to_be_bytes(),
        &2u32.to_be_bytes(),
        b"yz",
    ]
    .concat();
    let wal = [
        b"ONETRAFTWAL1".as_slice(),
        &state_digest,
        &(frame.len() as u32).to_be_bytes(),
        &frame,
        &Sha256::digest(&frame),
    ]
    .concat();
    assert_eq!(fs::read(wal_path(&path)).unwrap(), wal);

    let restored = RaftNode::new_persistent(1, vec![1, 2], Config::default(), path).unwrap();
    assert_eq!(restored.current_term, 3);
    assert_eq!(restored.voted_for, Some(2));
    assert_eq!(restored.commit_index, 6);
    assert_eq!(restored.last_applied, 5);
    assert_eq!(restored.boot_counter, 9);
    assert_eq!(restored.snapshot, node.snapshot);
    assert_eq!(*restored.log, *node.log);
    let _ = fs::remove_dir_all(dir);
}

#[test]
/// Voters edited in each node's config must change one node at a time, or a majority of the old
/// set and one of the new need not overlap. A change made while the node was stopped counts too.
fn voters_more_than_one_node_from_the_last_start_are_refused() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-voters-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let start = |peers: &[NodeId]| {
        RaftNode::new_persistent(1, peers.to_vec(), Config::default(), path.clone()).map(drop)
    };

    start(&[2, 3, 4, 5]).unwrap();
    let error = start(&[2, 3]).unwrap_err();
    assert!(
        error.contains("added: none; removed: 4, 5"),
        "두 노드를 한꺼번에 뺐습니다: {error}"
    );
    start(&[2, 3, 4]).unwrap();
    start(&[2, 3]).unwrap();
    assert!(
        start(&[2, 6]).is_err(),
        "노드 교체는 빼고 더하는 두 단계입니다"
    );
    start(&[2]).unwrap();
    start(&[2, 6]).unwrap();
    let _ = fs::remove_dir_all(dir);
}

#[test]
/// A state file written before the list existed has none; its node records the voters it starts
/// with.
fn a_state_file_without_voters_records_them_on_start() {
    let dir = std::env::temp_dir().join(format!("onetdns-raft-unlisted-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.state");
    let state = RaftNode::new(1, vec![2], Config::default())
        .encode_state()
        .unwrap();
    let unlisted = &state[..state.len() - (8 + 4 + 2 * 8)];
    fs::write(&path, [unlisted, &Sha256::digest(unlisted)].concat()).unwrap();

    RaftNode::new_persistent(1, vec![2, 3, 4], Config::default(), path.clone()).unwrap();
    assert!(
        RaftNode::new_persistent(1, vec![2], Config::default(), path).is_err(),
        "처음 시작할 때 투표 노드를 기록하지 않았습니다"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn malformed_voter_lists_are_refused() {
    let ids = |ids: &[u64]| {
        ids.iter()
            .flat_map(|id| id.to_be_bytes())
            .collect::<Vec<_>>()
    };
    assert_eq!(read_voters(&ids(&[1, 2, 9])), Some(vec![1, 2, 9]));
    for (bytes, why) in [
        (ids(&[]), "빈 목록"),
        (ids(&[0, 1]), "번호 0"),
        (ids(&[2, 1]), "내림차순"),
        (ids(&[1, 1]), "중복"),
        (ids(&[1])[..7].to_vec(), "잘린 번호"),
    ] {
        assert_eq!(read_voters(&bytes), None, "{why}");
    }
}
