use super::*;
use onetdns_core::test_scratch::ScratchDir;
use std::fs;
use std::io::Write;

use sha2::Digest;

use crate::raft::bytes::{put_bytes, put_entries, MUST_UNDERSTAND};
use crate::raft::log::Log;
use crate::raft::testing::{entry, has_followed, listing, vote_request};
use crate::raft::{Config, Kind, Msg, Output};

/// Term, vote, commit index, applied index and boot counter.
const PROGRESS_LEN: usize = 8 + (1 + 8) + 8 + 8 + 8;

fn encoded(node: &RaftNode) -> Vec<u8> {
    let mut out = Vec::new();
    node.write_state(&mut out).unwrap();
    out
}

#[test]
fn stable_state_roundtrip_and_checksum() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"persisted").unwrap();
    node.mark_applied(1).unwrap();
    node.mark_applied(2).unwrap();
    drop(node);
    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 2);
    assert_eq!(restored.last_applied(), 2);
    let mut bytes = fs::read(&path).unwrap();
    bytes[20] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(RaftNode::new_persistent(1, vec![1], Config::default(), path).is_err());
}

#[test]
fn a_later_term_is_on_disk_before_it_is_answered() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let open = |path: &Path| {
        let nodes = vec![1, 2, 3];
        let mut node =
            RaftNode::new_persistent(1, nodes.clone(), Config::default(), path.to_path_buf())
                .unwrap();
        has_followed(&mut node, &nodes);
        node.rewrite_state = true;
        node
    };
    let mut node = open(&path);
    assert_eq!(node.step(3, vote_request(9)).len(), 1);
    drop(node);
    let read = RaftNode::new_persistent(1, vec![1, 2, 3], Config::default(), path.clone()).unwrap();
    assert_eq!(read.term(), 9);

    let mut node = open(&dir.join("other.state"));
    node.storage_path = Some(path.join("below a file"));
    assert!(node.step(3, vote_request(9)).is_empty());
    assert!(node.fatal_error().is_some());
}

#[test]
fn a_snapshot_is_absent_only_when_all_of_it_is() {
    let read = |index: u64, term: u64| {
        let mut state = vec![0; PROGRESS_LEN];
        state.extend_from_slice(&index.to_be_bytes());
        state.extend_from_slice(&term.to_be_bytes());
        put_bytes(&mut state, &[]);
        put_entries(&mut state, &[]);
        StableState::read(&mut Reader::new(&state)).map(|state| state.snapshot)
    };
    assert_eq!(read(0, 0), Some(None));
    assert_eq!(read(3, 0), None);
    assert_eq!(read(0, 3), None);
}

#[test]
fn a_cluster_lists_no_more_nodes_than_a_message_holds() {
    let dir = ScratchDir::new();
    let cfg = Config::default();
    let most = cfg.part_bytes / size_of::<NodeId>();
    let start = |count: usize| {
        let peers = (1..=count as NodeId).collect();
        let path = dir.join(format!("{count}.state"));
        RaftNode::new_persistent(1, peers, cfg.clone(), path).map(drop)
    };
    assert_eq!(start(most), Ok(()));
    let refused = Err(format!("A Raft cluster has at most {most} nodes"));
    assert_eq!(start(most + 1), refused);
}

#[test]
fn state_and_log_files_are_readable_only_by_the_owner() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"persisted").unwrap();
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
}

#[test]
fn boot_session_is_monotonic_and_survives_restart() {
    let dir = ScratchDir::new();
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
}

#[test]
fn commit_only_progress_is_recovered_from_the_leader_after_restart() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node =
        RaftNode::new_persistent(1, vec![1, 2], Config::default(), path.clone()).unwrap();
    let append = Msg::AppendEntries {
        term: 1,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![entry(1, 1, b"change".to_vec())],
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
    assert_eq!(*restored.next_committed()[0].data, *b"change");
    restored.mark_applied(1).unwrap();
    drop(restored);

    let applied = RaftNode::new_persistent(1, vec![1, 2], Config::default(), path.clone()).unwrap();
    assert_eq!(applied.commit_index(), 1);
    assert_eq!(applied.last_applied(), 1);
}

#[test]
fn wal_appends_without_rewriting_base() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"one").unwrap();
    let base_snapshot = fs::read(&path).unwrap();
    let wal = wal_path(&path);
    let wal_before = fs::metadata(&wal).unwrap().len();
    node.propose(b"two").unwrap();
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
}

#[test]
fn wal_replays_conflict_truncation() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node =
        RaftNode::new_persistent(1, vec![1, 2, 3], Config::default(), path.clone()).unwrap();
    node.step(
        2,
        Msg::AppendEntries {
            term: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![entry(1, 1, b"old".to_vec())],
            leader_commit: 0,
        },
    );
    node.step(
        3,
        Msg::AppendEntries {
            term: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![entry(2, 1, b"new".to_vec())],
            leader_commit: 1,
        },
    );
    drop(node);
    let mut restored = RaftNode::new_persistent(1, vec![1, 2, 3], Config::default(), path).unwrap();
    assert_eq!(restored.last_index(), 1);
    let committed = restored.next_committed();
    assert_eq!(committed.len(), 1);
    assert_eq!(
        *committed[0].data, *b"new",
        "충돌로 덮인 항목이 재생돼야 한다"
    );
    restored.mark_applied(1).unwrap();
    assert!(restored.next_committed().is_empty());
}

#[test]
fn a_full_wal_starts_over_from_a_new_state_file() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    let wal_len = || fs::metadata(wal_path(&path)).unwrap().len();
    node.propose(b"first").unwrap();
    assert!(wal_len() > WAL_HEADER_LEN as u64);
    node.wal_len = node.capacity() as u64;
    node.propose(b"second").unwrap();
    assert_eq!(wal_len(), WAL_HEADER_LEN as u64);
    drop(node);
    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 3);
    assert_eq!(restored.commit_index(), 3);
}

#[test]
fn stale_wal_from_interrupted_compaction_is_discarded() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"a").unwrap();
    node.propose(b"b").unwrap();
    drop(node);

    let interrupted =
        RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    interrupted.store_state(&path).unwrap();
    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    assert_eq!(restored.last_index(), 3, "베이스가 상위집합이므로 무손실");
    assert_eq!(restored.commit_index(), 3);
}

#[test]
fn torn_wal_tail_is_ignored_and_repaired() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"a").unwrap();
    node.propose(b"b").unwrap();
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
        last_index = restored.propose(b"c").unwrap();
        drop(restored);
        let after = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
        assert_eq!(after.last_index(), last_index, "잘라 낸 자리에 이어 쓴다");
    }
}

#[test]
fn corrupted_wal_frame_before_a_valid_frame_is_rejected() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    node.propose(b"first").unwrap();
    node.propose(b"second").unwrap();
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
}

#[test]
fn non_current_state_version_is_rejected() {
    let mut bytes = encoded(&RaftNode::new(1, vec![1], Config::default()));
    let sealed = |bytes: &[u8]| [bytes, &Sha256::digest(bytes)].concat();
    assert!(decode_state(&sealed(&bytes)).is_ok());
    bytes[STATE_MAGIC.len() - 1] += 1;
    assert!(decode_state(&sealed(&bytes)).is_err());
}

#[test]
fn later_values_are_skipped_unless_marked_must_understand() {
    let state = encoded(&RaftNode::new(1, vec![1], Config::default()));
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
    let read_state = |bytes: &[u8]| decode_state(&sealed(bytes));
    let read_frame = |bytes: &[u8]| apply_wal_frame(&mut StableState::default(), bytes);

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
fn a_node_whose_memory_shrank_keeps_the_state_it_has() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let start = |capacity| {
        let cfg = Config {
            capacity,
            ..Config::default()
        };
        let mut node = RaftNode::new_persistent(1, vec![1], cfg, path.clone()).unwrap();
        while !node.is_leader() {
            node.tick();
        }
        node
    };
    let mut node = start(2_000);
    let last = node.propose(&[1; 1_500]).unwrap();
    node.mark_applied(last).unwrap();
    node.compact(vec![2; 1_500]).unwrap();
    drop(node);

    let mut node = start(100);
    let state = fs::read(&path).unwrap();
    assert_eq!(node.snapshot().unwrap().state(), [2; 1_500]);
    assert!(node.check_state(1_500).is_ok());
    assert!(node.check_state(1_501).is_err());
    assert!(node.propose(&[3; 200]).is_ok());
    assert_eq!(fs::read(&path).unwrap(), state, "WAL 에 덧붙인다");
}

#[test]
fn a_wal_frame_that_does_not_follow_the_log_is_refused() {
    let frame = |kept: u64, indexes: &[u64]| {
        let mut frame = vec![0; PROGRESS_LEN];
        put_u64(&mut frame, kept);
        let entries: Vec<_> = indexes.iter().map(|&at| entry(1, at, vec![])).collect();
        put_entries(&mut frame, &entries);
        frame
    };
    let apply = |frame: &[u8]| {
        let mut state = StableState {
            log: vec![entry(1, 1, vec![])],
            ..StableState::default()
        };
        apply_wal_frame(&mut state, frame).map(|()| state.log.len())
    };
    assert_eq!(apply(&frame(1, &[2, 3])), Ok(3));
    assert_eq!(apply(&frame(0, &[1])), Ok(1));
    for (kept, indexes) in [(1, [3, 4]), (1, [2, 4]), (0, [2, 3]), (2, [3, 4])] {
        assert!(apply(&frame(kept, &indexes)).is_err(), "{kept} {indexes:?}");
    }
    assert!(apply(&[]).is_err());
}

#[test]
fn state_and_wal_files_keep_their_format() {
    let dir = ScratchDir::new();
    let path = dir.join("node.state");
    let mut node =
        RaftNode::new_persistent(1, vec![1, 2], Config::default(), path.clone()).unwrap();
    let entry = |index, more, data: &[u8]| LogEntry {
        kind: if more { Kind::Part } else { Kind::End },
        ..entry(3, index, data.to_vec())
    };
    node.current_term = 3;
    node.voted_for = Some(2);
    node.commit_index = 6;
    node.last_applied = 5;
    node.boot_counter = 9;
    let snapshot = [
        b"state".as_slice(),
        &listing(&[1, 2, 3]),
        &24u32.to_be_bytes(),
    ]
    .concat();
    node.snapshot = Snapshot::read(5, 2, snapshot.clone());
    node.log = Log::stored(vec![entry(6, false, b"x")]);
    node.rewrite_state = true;
    node.persist().unwrap();
    node.log.push(entry(7, true, b"yz"));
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
        b"ONETRAFT\0\0\0\x02".as_slice(),
        &progress,
        &5u64.to_be_bytes(),
        &2u64.to_be_bytes(),
        &33u32.to_be_bytes(),
        &snapshot,
        &1u32.to_be_bytes(),
        &3u64.to_be_bytes(),
        &6u64.to_be_bytes(),
        &[1],
        &1u32.to_be_bytes(),
        b"x",
    ]
    .concat();
    let state_digest = Sha256::digest(&state);
    state.extend_from_slice(&state_digest);
    assert_eq!(fs::read(&path).unwrap(), state);

    let frame = [
        progress.as_slice(),
        &1u64.to_be_bytes(),
        &1u32.to_be_bytes(),
        &3u64.to_be_bytes(),
        &7u64.to_be_bytes(),
        &[0],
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
}
