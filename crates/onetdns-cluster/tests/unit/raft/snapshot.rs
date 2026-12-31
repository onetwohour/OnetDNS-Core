use super::*;
use onetdns_core::test_scratch::ScratchDir;

use crate::raft::log::Log;
use crate::raft::testing::{entry, listing, win_election, CAPACITY, PART};
use crate::raft::Config;

#[test]
fn state_machine_snapshot_compacts_prefix_and_survives_restart() {
    let dir = ScratchDir::new();
    let path = dir.join("raft.state");

    let mut node = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    for _ in 0..20 {
        node.tick();
    }
    assert!(node.is_leader());
    node.mark_applied(1).unwrap();
    for value in [b"one".as_slice(), b"two", b"three"] {
        let index = node.propose(value).unwrap();
        node.mark_applied(index).unwrap();
    }
    assert_eq!(
        node.applied_changes().count(),
        3,
        "투표 노드 목록은 변경이 아니다"
    );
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

    let next = node.propose(b"after-snapshot").unwrap();
    assert_eq!(next, included_index + 1);
    node.mark_applied(next).unwrap();
    drop(node);

    let restored = RaftNode::new_persistent(1, vec![1], Config::default(), path.clone()).unwrap();
    let snapshot = restored.snapshot().expect("스냅샷 영속 복구");
    assert_eq!(snapshot.index, included_index);
    assert_eq!(snapshot.term, included_term);
    assert_eq!(snapshot.state(), b"materialized-config");
    assert_eq!(restored.last_index(), next);
    assert_eq!(restored.entry_term(included_index), included_term);
    assert_eq!(restored.entry_term(next), restored.term());
    let applied: Vec<_> = restored
        .applied_changes()
        .map(|change| change.data)
        .collect();
    assert_eq!(applied, [b"after-snapshot".as_slice()]);
}

#[test]
fn a_snapshot_waits_for_as_much_log_as_the_last_one_takes() {
    let mut node = RaftNode::new(1, vec![1], Config::default());
    while !node.is_leader() {
        node.tick();
    }
    let step = 100 + size_of::<LogEntry>();
    let applied_until_due = |node: &mut RaftNode| {
        let mut bytes = 0;
        while !node.snapshot_due() {
            let last = node.propose(&[0; 100]).unwrap();
            node.mark_applied(last).unwrap();
            bytes += step;
        }
        bytes
    };
    let first = applied_until_due(&mut node);
    assert!((PART..PART + 2 * step).contains(&first), "{first}");
    node.compact(vec![0; 10 * PART]).unwrap();
    let second = applied_until_due(&mut node);
    assert!(
        (10 * PART..10 * PART + 2 * step).contains(&second),
        "{second}"
    );
}

#[test]
fn only_applied_changes_make_a_snapshot_due() {
    let mut node = RaftNode::new(1, vec![1], Config::default());
    win_election(&mut node);
    let last = node.propose(&[0; 2 * PART]).unwrap();
    assert!(!node.snapshot_due());
    node.mark_applied(last).unwrap();
    assert!(node.snapshot_due());
}

#[test]
fn a_log_with_less_room_than_a_message_is_compacted_before_it_fills() {
    let cfg = Config {
        capacity: 2 * size_of::<LogEntry>(),
        ..Config::default()
    };
    let mut node = RaftNode::new(1, vec![1], cfg);
    win_election(&mut node);
    while !node.snapshot_due() {
        let last = node.propose(b"x").unwrap();
        node.mark_applied(last).unwrap();
    }
}

#[test]
fn lagging_follower_installs_chunked_snapshot_before_log_suffix() {
    let mut leader = RaftNode::new(1, vec![1, 2], Config::default());
    leader.current_term = 3;
    leader.role = Role::Leader;
    leader.leader_id = Some(1);
    let entries = (1..=4).map(|index| entry(3, index, vec![index as u8]));
    leader.log = Log::stored(entries.collect());
    leader.commit_index = 4;
    leader.last_applied = 3;
    let snapshot_data = vec![0x5a; PART * 2 + 17];
    leader.compact(snapshot_data.clone()).unwrap();

    let mut follower = RaftNode::new(2, vec![1, 2], Config::default());
    let mut outbound = vec![leader.append_for(leader.peer(2).unwrap())];
    let mut installed = false;
    for _ in 0..16 {
        let mut next = Vec::new();
        for output in outbound {
            assert_eq!(output.to, 2);
            if let Msg::InstallSnapshot { data, .. } = &output.msg {
                assert!(data.len() <= PART);
            }
            let responses = follower.step(1, output.msg);
            if let Some(snapshot) = follower.pending_snapshot() {
                assert_eq!(snapshot.state(), snapshot_data);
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
    assert_eq!(follower.snapshot().unwrap().state(), snapshot_data);
    assert_eq!(follower.last_index(), 4, "스냅샷 뒤 로그 suffix도 복제");
    assert_eq!(follower.commit_index(), 4);
    assert_eq!(follower.entry_term(4), 3);
}

fn whole_snapshot(index: u64) -> Msg {
    Msg::InstallSnapshot {
        term: 1,
        leader: 1,
        last_included_index: index,
        last_included_term: 1,
        offset: 0,
        data: Snapshot::new(index, 1, b"state".to_vec(), &listing(&[1, 2, 3])).data,
        done: true,
    }
}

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
                .map(|index| entry(1, index, vec![index as u8]))
                .collect(),
            leader_commit: 5,
        },
    );
    follower.mark_applied(3).unwrap();
    follower.step(1, whole_snapshot(4));
    let snapshot = follower.pending_snapshot().unwrap();
    follower.mark_applied(5).unwrap();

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
fn a_node_stops_at_a_snapshot_it_has_no_memory_for() {
    let mut follower = RaftNode::new(2, vec![1, 2], Config::default());
    for (offset, data) in [(1, vec![1]), (0, Vec::new())] {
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
        assert!(follower.pending_snapshot().is_none());
    }

    for offset in (0..CAPACITY).step_by(PART) {
        let responses = follower.step(
            1,
            Msg::InstallSnapshot {
                term: 1,
                leader: 1,
                last_included_index: 10,
                last_included_term: 1,
                offset: offset as u64,
                data: vec![2; PART],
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
    assert!(follower.fatal_error().is_none());
    let answers = follower.step(
        1,
        Msg::InstallSnapshot {
            term: 1,
            leader: 1,
            last_included_index: 10,
            last_included_term: 1,
            offset: CAPACITY as u64,
            data: vec![3],
            done: true,
        },
    );
    assert!(answers.is_empty(), "{answers:?}");
    let error = follower.fatal_error().expect("담지 못하는 상태");
    assert!(error.contains(&CAPACITY.to_string()), "{error}");
    assert!(follower.pending_snapshot().is_none());
}
