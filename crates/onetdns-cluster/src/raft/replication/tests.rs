use super::*;
use std::collections::HashSet;

use crate::raft::testing::{tick_until_vote_request, Cluster};
use crate::raft::Config;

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
    assert!(node.next_committed().unwrap().data.is_empty());
    node.mark_applied(1).unwrap();
    node.propose(b"x".to_vec()).unwrap();
    assert_eq!(node.next_committed().unwrap().data, b"x");
    assert_eq!(node.last_applied(), 1);
    node.mark_applied(2).unwrap();
    assert_eq!(node.last_applied(), 2);
}

#[test]
fn proposal_batch_appends_contiguous_entries_atomically() {
    let mut node = RaftNode::new(1, vec![1], Config::default());
    for _ in 0..20 {
        node.tick();
    }
    node.mark_applied(1).unwrap();

    let indexes = node
        .propose_batch(vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()])
        .unwrap();
    assert_eq!(indexes, vec![2, 3, 4]);
    let committed = node.next_committed_batch(8);
    assert_eq!(committed.len(), 3);
    for (entry, (index, expected)) in committed
        .iter()
        .zip(indexes.into_iter().zip([b"a", b"b", b"c"]))
    {
        assert_eq!(entry.index, index);
        assert_eq!(entry.data, expected);
    }
    node.mark_applied_batch(2, 4).unwrap();
    assert_eq!(node.last_applied(), 4);
    assert!(node.mark_applied_batch(6, 6).is_err());

    let before = node.last_index();
    assert!(node
        .propose_batch(vec![b"valid".to_vec(), Vec::new()])
        .is_err());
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
    node.log = vec![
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
    ];
    node.match_index.insert(2, 2);
    node.next_index.insert(2, 3);

    node.handle_append_resp(2, 1, true, 1);

    assert_eq!(node.match_index.get(&2), Some(&2));
    assert_eq!(node.next_index.get(&2), Some(&3));
}
