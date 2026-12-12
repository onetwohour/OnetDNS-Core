use super::*;
use std::collections::HashSet;

use crate::raft::log::Log;
use crate::raft::testing::{tick_until_vote_request, Cluster};
use crate::raft::{Config, Snapshot, TEST_MAX_ENTRY_BYTES};

#[test]
/// A minority committing would give two answers.
fn minority_partition_cannot_commit_and_converges_after_heal() {
    let mut cluster = Cluster::new(5);
    let dropped = HashSet::new();
    for _ in 0..200 {
        cluster.step_all(&dropped);
        if cluster.leader().is_some() {
            break;
        }
    }
    let old_leader = cluster.leader().expect("초기 리더 선출");

    let all: Vec<NodeId> = (1..=5).collect();
    let mut minority = vec![old_leader];
    let companion = all
        .iter()
        .copied()
        .find(|id| *id != old_leader)
        .expect("동반 노드");
    minority.push(companion);
    let majority: Vec<NodeId> = all
        .iter()
        .copied()
        .filter(|id| !minority.contains(id))
        .collect();
    let groups = vec![minority.clone(), majority.clone()];

    let committed_before = cluster.node(old_leader).commit_index();
    let term_before = cluster.node(old_leader).term();

    let _ = cluster.node_mut(old_leader).propose(b"minority".to_vec());
    for _ in 0..200 {
        cluster.step_partitioned(&groups);
    }
    assert_eq!(
        cluster.node(old_leader).commit_index(),
        committed_before,
        "소수파는 커밋을 전진시킬 수 없다"
    );

    let new_leaders = cluster.leaders_in(&majority);
    assert_eq!(new_leaders.len(), 1, "다수파에 리더 1명");
    let new_leader = new_leaders[0];
    assert!(
        cluster.node(new_leader).term() > term_before,
        "새 리더의 term은 분단 이전보다 높다"
    );
    cluster
        .node_mut(new_leader)
        .propose(b"majority".to_vec())
        .expect("다수파 제안");
    for _ in 0..200 {
        cluster.step_partitioned(&groups);
    }
    let majority_committed = cluster.node(new_leader).commit_index();
    assert!(
        majority_committed > committed_before,
        "다수파는 커밋을 전진시킨다"
    );

    for _ in 0..400 {
        cluster.step_all(&dropped);
    }
    assert!(
        !cluster.node(old_leader).is_leader(),
        "이전 리더는 치유 후 강등된다"
    );
    assert_eq!(cluster.leaders_in(&all).len(), 1, "치유 후 리더는 1명뿐");
    assert!(
        cluster.node(old_leader).commit_index() >= majority_committed,
        "이전 리더가 다수파 커밋을 따라잡는다"
    );
}

#[test]
fn elects_and_replicates_in_batches() {
    let mut cluster = Cluster::new(3);
    let dropped = HashSet::new();
    for _ in 0..100 {
        cluster.step_all(&dropped);
        if cluster.leader().is_some() {
            break;
        }
    }
    let leader = cluster.leader().expect("리더 선출");
    let leader_index = cluster.idx(leader);
    for n in 0..600 {
        cluster.nodes[leader_index]
            .propose(format!("entry-{n}").into_bytes())
            .unwrap();
    }
    for _ in 0..100 {
        cluster.step_all(&dropped);
    }
    for node in &cluster.nodes {
        assert_eq!(node.last_index(), 601);
        assert_eq!(node.commit_index(), 601);
    }
}

#[test]
fn applied_index_only_moves_after_mark() {
    let mut node = RaftNode::new(1, vec![1], Config::default());
    for _ in 0..20 {
        node.tick();
    }
    assert!(node.next_committed()[0].data.is_empty());
    node.mark_applied(1, 1).unwrap();
    node.propose(b"x".to_vec()).unwrap();
    assert_eq!(node.next_committed()[0].data, b"x");
    assert_eq!(node.last_applied(), 1);
    node.mark_applied(2, 2).unwrap();
    assert_eq!(node.last_applied(), 2);
}

#[test]
fn proposed_entries_are_handed_out_and_marked_in_order() {
    let mut node = RaftNode::new(1, vec![1], Config::default());
    for _ in 0..20 {
        node.tick();
    }
    node.mark_applied(1, 1).unwrap();

    let entries = [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()];
    for (entry, index) in entries.iter().zip(2..) {
        assert_eq!(node.propose(entry.clone()), Ok(index));
    }
    let committed = node.next_committed();
    assert_eq!(committed.len(), 3);
    for (entry, (index, expected)) in committed.iter().zip((2..).zip(&entries)) {
        assert_eq!(entry.index, index);
        assert_eq!(&entry.data, expected);
    }
    node.mark_applied(2, 4).unwrap();
    assert_eq!(node.last_applied(), 4);
    assert!(node.mark_applied(6, 6).is_err());

    let before = node.last_index();
    assert!(node.propose(Vec::new()).is_err());
    assert!(node.propose(vec![0; TEST_MAX_ENTRY_BYTES + 1]).is_err());
    assert_eq!(node.last_index(), before);
}

/// Makes `node` the leader with `voter`'s pre-vote and vote.
fn win_election(node: &mut RaftNode, voter: NodeId) {
    let Msg::RequestVote { term, .. } = tick_until_vote_request(node) else {
        unreachable!();
    };
    node.step(
        voter,
        Msg::RequestVoteResp {
            term,
            granted: true,
        },
    );
    assert!(node.is_leader(), "표를 받고도 리더가 되지 못했다");
}

#[test]
fn entry_term_reveals_overwritten_proposal() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    win_election(&mut node, 2);
    let proposal_term = node.term();
    let index = node.propose(b"mine".to_vec()).unwrap();
    assert_eq!(node.entry_term(index), proposal_term);

    node.step(
        2,
        Msg::AppendEntries {
            term: proposal_term + 1,
            leader: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![
                LogEntry {
                    term: proposal_term + 1,
                    index: 1,
                    data: Vec::new(),
                },
                LogEntry {
                    term: proposal_term + 1,
                    index,
                    data: b"theirs".to_vec(),
                },
            ],
            leader_commit: index,
        },
    );
    assert_eq!(node.commit_index(), index);
    assert_ne!(
        node.entry_term(index),
        proposal_term,
        "덮인 항목의 term은 제안 term과 달라야 허위 커밋 감지가 가능"
    );
}

#[test]
fn failed_append_uses_follower_tail_hint_without_skipping_backtracking() {
    let mut node = RaftNode::new(
        1,
        vec![1, 2, 3],
        Config {
            election_base: 2,
            heartbeat: 1,
            ..Config::default()
        },
    );
    let entries = (1..=100)
        .map(|index| LogEntry {
            term: 1,
            index,
            data: vec![index as u8],
        })
        .collect();
    node.step(
        3,
        Msg::AppendEntries {
            term: 1,
            leader: 3,
            prev_log_index: 0,
            prev_log_term: 0,
            entries,
            leader_commit: 0,
        },
    );
    win_election(&mut node, 2);
    let term = node.term();
    assert_eq!(node.last_index(), 101, "새 term no-op 포함");

    let output = node.step(
        2,
        Msg::AppendEntriesResp {
            term,
            success: false,
            match_index: 5,
        },
    );
    let [Output {
        msg:
            Msg::AppendEntries {
                prev_log_index,
                entries,
                ..
            },
        ..
    }] = output.as_slice()
    else {
        panic!("즉시 재복제 메시지가 필요하다: {output:?}");
    };
    assert_eq!(*prev_log_index, 5, "follower 마지막 index 다음부터 재개");
    assert_eq!(entries.first().map(|entry| entry.index), Some(6));
}

#[test]
fn stale_term_append_rejected() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    node.step(
        2,
        Msg::AppendEntries {
            term: 5,
            leader: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Vec::new(),
            leader_commit: 0,
        },
    );
    let out = node.step(
        3,
        Msg::AppendEntries {
            term: 2,
            leader: 3,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Vec::new(),
            leader_commit: 0,
        },
    );
    assert!(matches!(
        out.first().map(|output| &output.msg),
        Some(Msg::AppendEntriesResp {
            term: 5,
            success: false,
            ..
        })
    ));
}

#[test]
fn committed_log_conflict_fails_before_mutation() {
    let mut node = RaftNode::new(1, vec![1, 2], Config::default());
    node.current_term = 1;
    node.log.push(LogEntry {
        term: 1,
        index: 1,
        data: b"committed".to_vec(),
    });
    node.commit_index = 1;
    let term = node.term().saturating_add(1);

    let output = node.step(
        2,
        Msg::AppendEntries {
            term,
            leader: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![LogEntry {
                term,
                index: 1,
                data: b"replacement".to_vec(),
            }],
            leader_commit: 1,
        },
    );

    assert!(output.is_empty());
    assert!(node.fatal_error().is_some());
    assert_eq!(node.log[0].data, b"committed");
    assert_eq!(node.commit_index(), 1);
}

#[test]
fn stale_success_response_cannot_regress_peer_progress() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    node.role = Role::Leader;
    node.current_term = 1;
    node.log = Log::stored(vec![
        LogEntry {
            term: 1,
            index: 1,
            data: vec![1],
        },
        LogEntry {
            term: 1,
            index: 2,
            data: vec![2],
        },
    ]);
    let peer = node.peer_mut(2).unwrap();
    peer.matched = 2;
    peer.next = 3;

    node.handle_append_resp(2, 1, true, 1);

    let peer = node.peer(2).unwrap();
    assert_eq!((peer.matched, peer.next), (2, 3));
}

#[test]
/// Kept, its progress would send each heartbeat one batch and then jump past the follower's log.
fn a_follower_that_lost_its_log_catches_up_without_waiting_for_heartbeats() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    node.role = Role::Leader;
    node.current_term = 1;
    node.log = Log::stored(
        (1..=3)
            .map(|index| LogEntry {
                term: 1,
                index,
                data: vec![1; TEST_MAX_ENTRY_BYTES],
            })
            .collect(),
    );
    let peer = node.peer_mut(2).unwrap();
    (peer.matched, peer.next) = (3, 4);
    let mut answer = |success, match_index| match node
        .handle_append_resp(2, 1, success, match_index)
        .as_slice()
    {
        [Output {
            msg: Msg::AppendEntries { prev_log_index, .. },
            ..
        }] => Some(*prev_log_index),
        [] => None,
        output => panic!("{output:?}"),
    };

    assert_eq!(answer(false, 0), Some(0));
    for taken in 1..=2 {
        assert_eq!(
            answer(true, taken),
            Some(taken),
            "다음 묶음은 하트비트를 기다리지 않고 받은 곳 다음부터 보내야 합니다"
        );
    }
    assert_eq!(answer(true, 3), None);
    let peer = node.peer(2).unwrap();
    assert_eq!((peer.matched, peer.next), (3, 4));
}

#[test]
fn malformed_appends_leave_the_log_alone() {
    let entry = |index, len| LogEntry {
        term: 1,
        index,
        data: vec![0; len],
    };
    let cases = [
        ("첫 항목이 이어지지 않음", vec![entry(2, 1)]),
        ("번호를 건너뜀", vec![entry(1, 1), entry(3, 1)]),
        ("번호가 겹침", vec![entry(1, 1), entry(1, 1)]),
        ("항목이 너무 큼", vec![entry(1, TEST_MAX_ENTRY_BYTES + 1)]),
    ];
    for (case, entries) in cases {
        let mut node = RaftNode::new(1, vec![1, 2], Config::default());
        let output = node.step(
            2,
            Msg::AppendEntries {
                term: 1,
                leader: 2,
                prev_log_index: 0,
                prev_log_term: 0,
                entries,
                leader_commit: 0,
            },
        );
        assert!(
            matches!(
                output.as_slice(),
                [Output {
                    msg: Msg::AppendEntriesResp { success: false, .. },
                    ..
                }]
            ),
            "{case}: {output:?}"
        );
        assert_eq!(node.last_index(), 0, "{case}");
    }
}

#[test]
/// A follower far behind catches up in several messages.
fn appends_start_after_the_snapshot_and_stop_at_the_limit() {
    let mut node = RaftNode::new(1, vec![1, 2], Config::default());
    node.snapshot = Some(Snapshot {
        index: 10,
        term: 1,
        data: b"state".to_vec(),
    });
    let sent = |node: &RaftNode| {
        let Msg::AppendEntries {
            prev_log_index,
            entries,
            ..
        } = node.append_for(node.peer(2).unwrap()).msg
        else {
            panic!("스냅샷 뒤의 항목은 로그로 보낸다");
        };
        (prev_log_index, entries.len())
    };
    let entries = |len| {
        (11..=13)
            .map(|index| LogEntry {
                term: 1,
                index,
                data: vec![1; len],
            })
            .collect()
    };
    node.log = Log::stored(entries(1));
    for (next, expected) in [(11, (10, 3)), (13, (12, 1)), (14, (13, 0))] {
        node.peer_mut(2).unwrap().next = next;
        assert_eq!(sent(&node), expected);
    }

    node.log = Log::stored(entries(TEST_MAX_ENTRY_BYTES));
    node.peer_mut(2).unwrap().next = 11;
    assert_eq!(sent(&node), (10, 1), "헤더까지 더하면 둘은 들어가지 않는다");
}

/// Fills an empty log with the largest changes, then smaller ones, down to `smallest` bytes.
fn fill(node: &mut RaftNode, smallest: usize) {
    let mut entry = LogEntry {
        term: 1,
        index: 1,
        data: vec![0; TEST_MAX_ENTRY_BYTES],
    };
    while entry.data.len() >= smallest {
        while node.log.has_room(&entry, TEST_MAX_ENTRY_BYTES) {
            node.log.push(entry.clone());
            entry.index += 1;
        }
        entry.data.truncate(entry.data.len() / 2);
    }
}

#[test]
/// Its changes stay refused until earlier ones are applied, but a new leader can still commit them.
fn a_full_log_refuses_changes_and_takes_the_no_op() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    node.current_term = 1;
    fill(&mut node, 1);
    let full = node.last_index();
    win_election(&mut node, 2);
    assert_eq!(node.last_index(), full + 1, "no-op은 들어간다");
    assert!(node.propose(b"x".to_vec()).is_err());
    assert!(node.fatal_error().is_none());

    node.step(
        2,
        Msg::AppendEntriesResp {
            term: node.term(),
            success: true,
            match_index: full + 1,
        },
    );
    let entries = node.next_committed();
    node.mark_applied(1, entries.last().unwrap().index).unwrap();
    node.compact(b"state".to_vec()).unwrap();
    assert!(node.propose(b"x".to_vec()).is_ok());
}

#[test]
/// Stopping instead would take down a node that only applies slowly.
fn a_follower_takes_what_its_log_has_room_for() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    fill(&mut node, TEST_MAX_ENTRY_BYTES);
    let full = node.last_index();
    node.log.truncate(full as usize - 1);
    let entry = |index| LogEntry {
        term: 1,
        index,
        data: vec![0; TEST_MAX_ENTRY_BYTES],
    };
    let offer = |prev_log_index, entries| Msg::AppendEntries {
        term: 1,
        leader: 3,
        prev_log_index,
        prev_log_term: 1,
        entries,
        leader_commit: 0,
    };
    let both = offer(full - 1, vec![entry(full), entry(full + 1)]);
    assert_eq!(matched(&mut node, both), Some(full));
    let rest = offer(full, vec![entry(full + 1)]);
    assert_eq!(matched(&mut node, rest.clone()), Some(full));
    assert!(node.fatal_error().is_none());

    node.commit_index = full;
    node.mark_applied(1, full).unwrap();
    node.compact(b"state".to_vec()).unwrap();
    assert_eq!(matched(&mut node, rest), Some(full + 1));
}

#[test]
/// The two would exchange the same refused entries as fast as the network allows.
fn a_leader_waits_for_the_heartbeat_when_nothing_new_was_taken() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    win_election(&mut node, 2);
    node.propose(b"a".to_vec()).unwrap();
    node.propose(b"b".to_vec()).unwrap();
    let acknowledged = |node: &mut RaftNode, match_index| {
        node.step(
            3,
            Msg::AppendEntriesResp {
                term: node.term(),
                success: true,
                match_index,
            },
        )
        .len()
    };
    assert_eq!(
        acknowledged(&mut node, 2),
        1,
        "나아갔으면 나머지를 바로 보낸다"
    );
    assert_eq!(acknowledged(&mut node, 2), 0);
    let heartbeat = node.force_replicate();
    assert!(heartbeat.iter().any(
        |output| matches!(&output.msg, Msg::AppendEntries { prev_log_index: 2, entries, .. } if entries.len() == 1)
    ));
}

/// An append from node 3 with entries of `term` after `prev_log_index`.
fn append(term: u64, prev_log_index: u64, prev_log_term: u64, count: u64, commit: u64) -> Msg {
    Msg::AppendEntries {
        term,
        leader: 3,
        prev_log_index,
        prev_log_term,
        entries: (prev_log_index + 1..=prev_log_index + count)
            .map(|index| LogEntry {
                term,
                index,
                data: vec![index as u8],
            })
            .collect(),
        leader_commit: commit,
    }
}

/// The index `node` says it matches after `message` from node 3, or `None` when it refuses.
fn matched(node: &mut RaftNode, message: Msg) -> Option<u64> {
    match node.step(3, message).as_slice() {
        [Output {
            msg:
                Msg::AppendEntriesResp {
                    success,
                    match_index,
                    ..
                },
            ..
        }] => success.then_some(*match_index),
        output => panic!("{output:?}"),
    }
}

#[test]
/// What follows may still conflict with the leader's log.
fn an_append_commits_only_the_entries_it_covers() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    assert_eq!(matched(&mut node, append(1, 0, 0, 5, 0)), Some(5));
    let mut covered = append(1, 0, 0, 3, 5);
    let Msg::AppendEntries { term, .. } = &mut covered else {
        unreachable!();
    };
    *term = 2;
    assert_eq!(matched(&mut node, covered), Some(3));
    assert_eq!(node.commit_index(), 3);
    assert_eq!(node.last_index(), 5);
}

#[test]
/// The follower would refuse every append otherwise: the leader steps back on each refusal, away
/// from the entries the follower still holds.
fn appends_that_start_behind_the_snapshot_are_accepted() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    assert_eq!(matched(&mut node, append(1, 0, 0, 10, 10)), Some(10));
    node.mark_applied(1, 10).unwrap();
    node.compact(b"state".to_vec()).unwrap();

    for (prev_log_index, count, expected) in [(8, 2, 10), (0, 4, 10), (5, 0, 10), (8, 4, 12)] {
        let message = append(1, prev_log_index, 1, count, 10);
        assert_eq!(
            matched(&mut node, message),
            Some(expected),
            "{prev_log_index}"
        );
    }
    assert_eq!(node.last_index(), 12);
    assert_eq!(node.retained_log_len(), 2);
    assert_eq!(node.commit_index(), 10);
}

#[test]
/// Its peers may have replaced the entries they acknowledged then.
fn a_leader_elected_again_forgets_its_earlier_progress() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    assert_eq!(matched(&mut node, append(1, 0, 0, 5, 0)), Some(5));
    win_election(&mut node, 2);
    node.step(
        2,
        Msg::AppendEntriesResp {
            term: node.term(),
            success: true,
            match_index: 5,
        },
    );
    assert_eq!(
        node.commit_index(),
        0,
        "앞 term의 항목은 세어서 커밋하지 않는다"
    );

    let replacing = append(node.term() + 1, 0, 0, 1, 0);
    assert_eq!(matched(&mut node, replacing), Some(1));
    assert_eq!(node.last_index(), 1, "다른 리더가 나머지를 잘라 냈다");
    win_election(&mut node, 2);
    assert_eq!(node.commit_index(), 0);
}

#[test]
/// Waiting for the first refusal would cost every election a round trip.
fn a_new_leader_sends_its_no_op_at_once() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    let Msg::RequestVote { term, .. } = tick_until_vote_request(&mut node) else {
        unreachable!();
    };
    let output = node.step(
        2,
        Msg::RequestVoteResp {
            term,
            granted: true,
        },
    );
    assert_eq!(output.len(), 2);
    for Output { msg, .. } in output {
        assert!(
            matches!(&msg, Msg::AppendEntries { prev_log_index: 0, entries, .. } if entries.len() == 1),
            "{msg:?}"
        );
    }
}
