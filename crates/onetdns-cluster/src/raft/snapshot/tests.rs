use super::*;
use std::fs;

use crate::raft::log::Log;
use crate::raft::{Config, TEST_MAX_ENTRY_BYTES};

#[test]
fn state_machine_snapshot_compacts_prefix_and_survives_restart() {
    let dir = std::env::temp_dir().join(format!(
        "onetdns-raft-state-snapshot-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("raft.state");

    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    assert!(node.is_leader());
    node.mark_applied(1, 1).unwrap();
    for value in [b"one".as_slice(), b"two", b"three"] {
        let index = node.propose(value.to_vec()).unwrap();
        node.mark_applied(index, index).unwrap();
    }
    let included_index = node.last_applied();
    let included_term = node.entry_term(included_index);
    node.compact(b"materialized-config".to_vec()).unwrap();

    assert_eq!(node.snapshot().unwrap().index, included_index);
    assert_eq!(node.snapshot().unwrap().term, included_term);
    assert_eq!(
        node.retained_log_len(),
        0,
        "적용된 접두사는 메모리에서 제거"
    );
    assert_eq!(node.last_index(), included_index, "절대 index는 유지");

    let next = node.propose(b"after-snapshot".to_vec()).unwrap();
    assert_eq!(next, included_index + 1);
    node.mark_applied(next, next).unwrap();
    drop(node);

    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    let snapshot = restored.snapshot().expect("스냅샷 영속 복구");
    assert_eq!(snapshot.index, included_index);
    assert_eq!(snapshot.term, included_term);
    assert_eq!(snapshot.data, b"materialized-config");
    assert_eq!(restored.last_index(), next);
    assert_eq!(restored.entry_term(included_index), included_term);
    assert_eq!(restored.entry_term(next), restored.term());
    assert_eq!(
        restored.applied_entries_after_snapshot()[0].data,
        b"after-snapshot"
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn lagging_follower_installs_chunked_snapshot_before_log_suffix() {
    let mut leader = RaftNode::new(1, vec![1, 2], Config::default());
    leader.current_term = 3;
    leader.role = Role::Leader;
    leader.leader_id = Some(1);
    let entries = (1..=4).map(|index| LogEntry {
        term: 3,
        index,
        data: vec![index as u8],
    });
    leader.log = Log::stored(entries.collect());
    leader.commit_index = 4;
    leader.last_applied = 3;
    let snapshot_data = vec![0x5a; TEST_MAX_ENTRY_BYTES * 2 + 17];
    leader.compact(snapshot_data.clone()).unwrap();

    let mut follower = RaftNode::new(2, vec![1, 2], Config::default());
    let mut outbound = vec![leader.append_for(leader.peer(2).unwrap())];
    let mut installed = false;
    for _ in 0..16 {
        let mut next = Vec::new();
        for output in outbound {
            assert_eq!(output.to, 2);
            let responses = follower.step(1, output.msg);
            if let Some(snapshot) = follower.pending_snapshot() {
                assert_eq!(snapshot.data, snapshot_data);
                let response = follower
                    .finish_snapshot_install(snapshot)
                    .unwrap()
                    .expect("상태머신 적용 뒤 설치 완료 ACK");
                next.extend(leader.step(2, response.msg));
                installed = true;
            }
            for response in responses {
                next.extend(leader.step(2, response.msg));
            }
        }
        outbound = next;
        if installed
            && follower.last_index() == leader.last_index()
            && follower.commit_index() == leader.commit_index()
        {
            break;
        }
    }

    assert!(installed, "로그가 잘린 follower에는 InstallSnapshot이 필요");
    assert_eq!(follower.snapshot().unwrap().index, 3);
    assert_eq!(follower.snapshot().unwrap().data, snapshot_data);
    assert_eq!(follower.last_index(), 4, "스냅샷 뒤 로그 suffix도 복제");
    assert_eq!(follower.commit_index(), 4);
    assert_eq!(follower.entry_term(4), 3);
}

/// A complete snapshot of `index` from node 1, in one chunk.
fn whole_snapshot(index: u64) -> Msg {
    Msg::InstallSnapshot {
        term: 1,
        leader: 1,
        last_included_index: index,
        last_included_term: 1,
        offset: 0,
        data: b"state".to_vec(),
        done: true,
    }
}

/// Node 3 leads in term 2.
fn heartbeat_from_a_later_leader() -> Msg {
    Msg::AppendEntries {
        term: 2,
        leader: 3,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: Vec::new(),
        leader_commit: 0,
    }
}

#[test]
/// Mixing chunks from two snapshots would corrupt the state.
fn pending_snapshot_is_discarded_when_a_new_term_leader_arrives() {
    let mut follower = RaftNode::new(2, vec![1, 2, 3], Config::default());
    let responses = follower.step(1, whole_snapshot(10));
    assert!(responses.is_empty(), "상태머신 설치 전에는 ACK하지 않음");
    assert!(follower.pending_snapshot().is_some());

    follower.step(3, heartbeat_from_a_later_leader());

    assert!(follower.pending_snapshot().is_none());
    assert_eq!(follower.term(), 2);
    assert_eq!(follower.leader(), Some(3));
}

#[test]
/// The state machine holds it by then, and what a snapshot covers is committed.
fn an_install_under_way_finishes_after_its_leader_is_gone() {
    let mut follower = RaftNode::new(2, vec![1, 2, 3], Config::default());
    follower.step(1, whole_snapshot(10));
    let snapshot = follower.pending_snapshot().unwrap();
    follower.step(3, heartbeat_from_a_later_leader());

    assert_eq!(follower.finish_snapshot_install(snapshot), Ok(None));
    assert_eq!(follower.last_applied(), 10);
    assert_eq!(follower.commit_index(), 10);
    assert_eq!(follower.last_index(), 10);
}

#[test]
/// Installing it would take the state machine back.
fn a_snapshot_behind_the_applied_index_is_not_installed() {
    let mut follower = RaftNode::new(2, vec![1, 2, 3], Config::default());
    follower.step(
        1,
        Msg::AppendEntries {
            term: 1,
            leader: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: (1..=5)
                .map(|index| LogEntry {
                    term: 1,
                    index,
                    data: vec![index as u8],
                })
                .collect(),
            leader_commit: 5,
        },
    );
    follower.mark_applied(1, 3).unwrap();
    follower.step(1, whole_snapshot(4));
    let snapshot = follower.pending_snapshot().unwrap();
    follower.mark_applied(4, 5).unwrap();

    assert!(follower.pending_snapshot().is_none());
    assert!(follower.finish_snapshot_install(snapshot).is_err());
    assert_eq!(follower.last_applied(), 5);
    assert!(
        matches!(
            follower.step(1, whole_snapshot(4)).as_slice(),
            [Output {
                msg: Msg::InstallSnapshotResp {
                    installed: true,
                    ..
                },
                ..
            }]
        ),
        "리더는 그 뒤부터 보내면 된다"
    );
}

#[test]
fn snapshot_receiver_rejects_out_of_order_and_over_budget_chunks() {
    let mut follower = RaftNode::new(2, vec![1, 2], Config::default());
    for (offset, data) in [(1, vec![1]), (0, vec![1; TEST_MAX_ENTRY_BYTES + 1])] {
        let refused = follower.step(
            1,
            Msg::InstallSnapshot {
                term: 1,
                leader: 1,
                last_included_index: 10,
                last_included_term: 1,
                offset,
                data,
                done: false,
            },
        );
        assert!(matches!(
            refused.first().map(|output| &output.msg),
            Some(Msg::InstallSnapshotResp {
                next_offset: 0,
                installed: false,
                ..
            })
        ));
        assert!(follower.incoming_snapshot.is_none());
    }

    for chunk in 0..(MAX_SNAPSHOT_BYTES / TEST_MAX_ENTRY_BYTES) {
        let offset = chunk * TEST_MAX_ENTRY_BYTES;
        let responses = follower.step(
            1,
            Msg::InstallSnapshot {
                term: 1,
                leader: 1,
                last_included_index: 10,
                last_included_term: 1,
                offset: offset as u64,
                data: vec![2; TEST_MAX_ENTRY_BYTES],
                done: false,
            },
        );
        assert!(matches!(
            responses.first().map(|output| &output.msg),
            Some(Msg::InstallSnapshotResp {
                installed: false,
                ..
            })
        ));
    }
    let rejected = follower.step(
        1,
        Msg::InstallSnapshot {
            term: 1,
            leader: 1,
            last_included_index: 10,
            last_included_term: 1,
            offset: MAX_SNAPSHOT_BYTES as u64,
            data: vec![3],
            done: true,
        },
    );
    assert!(matches!(
        rejected.first().map(|output| &output.msg),
        Some(Msg::InstallSnapshotResp {
            next_offset,
            installed: false,
            ..
        }) if *next_offset == MAX_SNAPSHOT_BYTES as u64
    ));
    assert_eq!(
        follower
            .incoming_snapshot
            .as_ref()
            .map(|incoming| incoming.data.len()),
        Some(MAX_SNAPSHOT_BYTES)
    );
    assert!(follower.pending_snapshot().is_none());
}
