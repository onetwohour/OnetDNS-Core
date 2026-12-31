use super::*;
use std::collections::HashSet;

use crate::raft::log::Log;
use crate::raft::testing::{
    acknowledged, entry, formed, listing, tick_until_vote_request, voters, win_election, Cluster,
    CAPACITY, PART,
};
use crate::raft::{Config, Snapshot};

#[test]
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

    let _ = cluster.node_mut(old_leader).propose(b"minority");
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
        .propose(b"majority")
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
            .propose(format!("entry-{n}").as_bytes())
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
    node.mark_applied(1).unwrap();
    node.propose(b"x").unwrap();
    assert_eq!(*node.next_committed()[0].data, *b"x");
    assert_eq!(node.last_applied(), 1);
    node.mark_applied(2).unwrap();
    assert_eq!(node.last_applied(), 2);
}

#[test]
fn proposed_entries_are_handed_out_and_marked_in_order() {
    let mut node = RaftNode::new(1, vec![1], Config::default());
    for _ in 0..20 {
        node.tick();
    }
    node.mark_applied(1).unwrap();

    let entries = [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()];
    for (entry, index) in entries.iter().zip(2..) {
        assert_eq!(node.propose(entry), Ok(index));
    }
    let committed = node.next_committed();
    assert_eq!(committed.len(), 3);
    for (entry, (index, expected)) in committed.iter().zip((2..).zip(&entries)) {
        assert_eq!(entry.index, index);
        assert_eq!(*entry.data, **expected);
    }
    node.mark_applied(4).unwrap();
    assert_eq!(node.last_applied(), 4);
    for index in [3, 4, 6] {
        assert!(node.mark_applied(index).is_err(), "{index}");
    }

    let before = node.last_index();
    assert!(node.propose(&[]).is_err());
    assert_eq!(node.last_index(), before);
}

#[test]
fn committed_changes_are_handed_out_a_message_at_a_time() {
    let mut node = RaftNode::new(1, vec![1], Config::default());
    win_election(&mut node);
    node.mark_applied(1).unwrap();
    for _ in 0..3 {
        node.propose(&[1; PART / 2 + 1]).unwrap();
    }
    assert_eq!(node.next_committed().len(), 2);
    node.mark_applied(3).unwrap();
    assert_eq!(node.next_committed().len(), 1);
}

#[test]
fn a_change_longer_than_a_message_reaches_every_node_whole() {
    let mut cluster = Cluster::new(3);
    let none = HashSet::new();
    while cluster.leader().is_none() {
        cluster.step_all(&none);
    }
    let leader = cluster.leader().unwrap();
    let change: Vec<u8> = (0..PART * 5 + 3).map(|at| at as u8).collect();
    let last = cluster.node_mut(leader).propose(&change).unwrap();
    assert_eq!(last, 1 + 6, "여섯 조각으로 나눕니다");
    let after = cluster.node_mut(leader).propose(b"after").unwrap();
    for _ in 0..50 {
        cluster.step_all(&none);
    }
    for node in &mut cluster.nodes {
        let mut applied = Vec::new();
        while let Some(last) = node.next_committed().last() {
            applied.extend(
                node.next_committed()
                    .iter()
                    .map(|change| change.data.to_vec()),
            );
            node.mark_applied(last.index).unwrap();
        }
        assert_eq!(applied, [Vec::new(), change.clone(), b"after".to_vec()]);
        assert_eq!(node.last_applied(), after);
    }
}

#[test]
fn a_change_whose_parts_are_not_all_committed_waits() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    win_election(&mut node);
    let last = node.propose(&[7; PART + 1]).unwrap();
    let acknowledge = |node: &mut RaftNode, match_index| {
        node.step(2, acknowledged(node, match_index));
        let changes = node.next_committed();
        changes
            .iter()
            .map(|change| change.index)
            .collect::<Vec<_>>()
    };
    assert_eq!(acknowledge(&mut node, last - 1), [1]);
    assert_eq!(acknowledge(&mut node, last), [1, last]);
}

#[test]
fn a_change_fits_the_smallest_node_that_has_answered() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    win_election(&mut node);
    let room = |node: &RaftNode| {
        let fits = |bytes: &usize| node.check_size("It", *bytes).is_ok();
        (0..).take_while(fits).last().unwrap()
    };
    assert_eq!(room(&node), CAPACITY);
    for (peer, capacity, expected) in [
        (2, CAPACITY as u64 + 1, CAPACITY),
        (3, 1_000, 1_000),
        (2, 2_000, 1_000),
        (3, 3_000, 2_000),
    ] {
        node.step(
            peer,
            Msg::AppendEntriesResp {
                term: node.term(),
                success: true,
                match_index: 1,
                capacity,
                listed: 0,
            },
        );
        assert_eq!(room(&node), expected);
    }
    assert_eq!(
        node.check_size("The change", 2_001).unwrap_err(),
        "The change takes 2001 bytes, but cluster node 2 has memory for only 2000"
    );
    let end = node.last_index();
    assert!(node.propose(&[0; 2_000]).is_err(), "머리도 셉니다");
    assert_eq!(node.last_index(), end);
    assert!(node.propose(&[0; 1_500]).is_ok());

    let term = node.term() + 1;
    node.step(3, append(term, node.last_index(), node.term(), 0, 0));
    win_election(&mut node);
    assert_eq!(room(&node), 2_000, "앞서 들은 크기를 기억합니다");
}

#[test]
fn a_follower_tells_the_leader_how_much_it_has_room_for() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    let told = |node: &mut RaftNode| match node.step(3, append(1, 0, 0, 1, 0)).as_slice() {
        [Output {
            msg: Msg::AppendEntriesResp { capacity, .. },
            ..
        }] => *capacity,
        other => panic!("{other:?}"),
    };
    assert_eq!(told(&mut node), CAPACITY as u64);
    let larger = Snapshot::new(1, 1, vec![0; CAPACITY], &listing(&[1, 2, 3]));
    let bytes = larger.data.len() as u64;
    node.snapshot = Some(larger);
    assert_eq!(
        told(&mut node),
        bytes,
        "이미 담은 상태보다 작게 말하지 않는다"
    );
}

#[test]
fn entry_term_reveals_overwritten_proposal() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    win_election(&mut node);
    let proposal_term = node.term();
    let index = node.propose(b"mine").unwrap();
    assert_eq!(node.entry_term(index), proposal_term);

    node.step(
        2,
        Msg::AppendEntries {
            term: proposal_term + 1,
            leader: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![
                entry(proposal_term + 1, 1, Vec::new()),
                entry(proposal_term + 1, index, b"theirs".to_vec()),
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
        .map(|index| entry(1, index, vec![index as u8]))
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
    win_election(&mut node);
    let term = node.term();
    assert_eq!(node.last_index(), 101, "새 term no-op 포함");

    let output = node.step(
        2,
        Msg::AppendEntriesResp {
            term,
            success: false,
            match_index: 5,
            capacity: CAPACITY as u64,
            listed: 0,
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
    node.log.push(entry(1, 1, b"committed".to_vec()));
    node.commit_index = 1;
    let term = node.term().saturating_add(1);

    let output = node.step(
        2,
        Msg::AppendEntries {
            term,
            leader: 2,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![entry(term, 1, b"replacement".to_vec())],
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
    node.log = Log::stored(vec![entry(1, 1, vec![1]), entry(1, 2, vec![2])]);
    let peer = node.peer_mut(2).unwrap();
    peer.matched = 2;
    peer.next = 3;

    node.handle_append_resp(2, 1, true, 1, 0, 0);

    let peer = node.peer(2).unwrap();
    assert_eq!((peer.matched, peer.next), (2, 3));
}

#[test]
fn a_follower_that_lost_its_log_catches_up_without_waiting_for_heartbeats() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    node.role = Role::Leader;
    node.current_term = 1;
    node.log = Log::stored(
        (1..=3)
            .map(|index| entry(1, index, vec![1; PART]))
            .collect(),
    );
    let peer = node.peer_mut(2).unwrap();
    (peer.matched, peer.next) = (3, 4);
    let mut answer = |success, match_index| match node
        .handle_append_resp(2, 1, success, match_index, 0, 0)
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
    let entry = |index| entry(1, index, vec![0]);
    let cases = [
        ("첫 항목이 이어지지 않음", vec![entry(2)]),
        ("번호를 건너뜀", vec![entry(1), entry(3)]),
        ("번호가 겹침", vec![entry(1), entry(1)]),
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
fn appends_start_after_the_snapshot_and_stop_at_the_limit() {
    let mut node = RaftNode::new(1, vec![1, 2], Config::default());
    node.snapshot = Some(Snapshot::new(10, 1, b"state".to_vec(), &listing(&[1, 2])));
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
            .map(|index| entry(1, index, vec![1; len]))
            .collect()
    };
    node.log = Log::stored(entries(1));
    for (next, expected) in [(11, (10, 3)), (13, (12, 1)), (14, (13, 0))] {
        node.peer_mut(2).unwrap().next = next;
        assert_eq!(sent(&node), expected);
    }

    node.log = Log::stored(entries(PART));
    node.peer_mut(2).unwrap().next = 11;
    assert_eq!(sent(&node), (10, 1), "헤더까지 더하면 둘은 들어가지 않는다");
}

fn fill(node: &mut RaftNode, smallest: usize) {
    let mut entry = entry(1, 1, vec![0; PART]);
    while entry.data.len() >= smallest {
        while node.log_has_room(std::slice::from_ref(&entry)) {
            node.log.push(entry.clone());
            entry.index += 1;
        }
        entry.data.truncate(entry.data.len() / 2);
    }
}

#[test]
fn a_full_log_refuses_changes_and_takes_the_first_entry_of_a_leader() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    node.current_term = 1;
    fill(&mut node, 1);
    let full = node.last_index();
    let spare = LOG_COPIES * CAPACITY - node.log.bytes();
    assert!(spare <= size_of::<LogEntry>(), "{spare}바이트가 남았다");
    win_election(&mut node);
    assert_eq!(node.last_index(), full + 1, "리더의 첫 항목은 들어간다");
    assert!(node.propose(b"x").is_err());
    assert!(node.fatal_error().is_none());

    node.step(2, acknowledged(&node, full + 1));
    while let Some(last) = node.next_committed().last() {
        node.mark_applied(last.index).unwrap();
    }
    node.compact(b"state".to_vec()).unwrap();
    assert!(node.propose(b"x").is_ok());
}

#[test]
fn a_change_enters_the_log_whole_or_not_at_all() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    node.current_term = 1;
    fill(&mut node, PART);
    let full = node.last_index();
    node.log.truncate(full as usize - 3);
    win_election(&mut node);
    let first = node.last_index();
    let free = LOG_COPIES * CAPACITY - node.log.bytes();
    let parts = free / (size_of::<LogEntry>() + PART);
    assert!(parts > 1);
    assert!(node.propose(&vec![0; (parts + 1) * PART]).is_err());
    assert_eq!(node.last_index(), first);
    assert_eq!(
        node.propose(&vec![0; parts * PART]),
        Ok(first + parts as u64)
    );
}

#[test]
fn a_full_log_takes_the_first_entries_of_repeated_elections() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    fill(&mut node, 1);
    let mut first = voters(1, node.last_index() + 1, &[1, 2, 3]);
    for _ in 0..PART / (size_of::<LogEntry>() + first.data.len()) {
        assert!(node.log_has_room(std::slice::from_ref(&first)));
        node.log.push(first.clone());
        first.index += 1;
    }
}

#[test]
fn a_follower_takes_what_its_log_has_room_for() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    fill(&mut node, PART);
    let full = node.last_index();
    node.log.truncate(full as usize - 1);
    let entry = |index| entry(1, index, vec![0; PART]);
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
    node.mark_applied(full).unwrap();
    node.compact(b"state".to_vec()).unwrap();
    assert_eq!(matched(&mut node, rest), Some(full + 1));
}

#[test]
fn a_leader_waits_for_the_heartbeat_when_nothing_new_was_taken() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    win_election(&mut node);
    node.propose(b"a").unwrap();
    node.propose(b"b").unwrap();
    let sent = |node: &mut RaftNode| node.step(3, acknowledged(node, 2)).len();
    assert_eq!(sent(&mut node), 1, "나아갔으면 나머지를 바로 보낸다");
    assert_eq!(sent(&mut node), 0);
    let heartbeat = node.force_replicate();
    assert!(heartbeat.iter().any(
        |output| matches!(&output.msg, Msg::AppendEntries { prev_log_index: 2, entries, .. } if entries.len() == 1)
    ));
}

fn append(term: u64, prev_log_index: u64, prev_log_term: u64, count: u64, commit: u64) -> Msg {
    Msg::AppendEntries {
        term,
        leader: 3,
        prev_log_index,
        prev_log_term,
        entries: (prev_log_index + 1..=prev_log_index + count)
            .map(|index| entry(term, index, vec![index as u8]))
            .collect(),
        leader_commit: commit,
    }
}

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
fn appends_that_start_behind_the_snapshot_are_accepted() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    assert_eq!(matched(&mut node, append(1, 0, 0, 10, 10)), Some(10));
    node.mark_applied(10).unwrap();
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
fn a_leader_elected_again_forgets_its_earlier_progress() {
    let mut node = RaftNode::new(1, vec![1, 2, 3], Config::default());
    assert_eq!(matched(&mut node, append(1, 0, 0, 5, 0)), Some(5));
    win_election(&mut node);
    node.step(2, acknowledged(&node, 5));
    assert_eq!(
        node.commit_index(),
        0,
        "앞 term의 항목은 세어서 커밋하지 않는다"
    );

    let replacing = append(node.term() + 1, 0, 0, 1, 0);
    assert_eq!(matched(&mut node, replacing), Some(1));
    assert_eq!(node.last_index(), 1, "다른 리더가 나머지를 잘라 냈다");
    win_election(&mut node);
    assert_eq!(node.commit_index(), 0);
}

#[test]
fn a_new_leader_sends_its_first_entry_at_once() {
    let mut node = formed(1, vec![1, 2, 3], Config::default());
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
            matches!(&msg, Msg::AppendEntries { prev_log_index: 1, entries, .. } if entries.len() == 1),
            "{msg:?}"
        );
    }
}
