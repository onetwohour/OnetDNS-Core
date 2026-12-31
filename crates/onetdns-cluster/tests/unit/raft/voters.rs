use std::collections::HashSet;

use onetdns_core::test_scratch::ScratchDir;

use super::*;
use crate::raft::bytes::{put_entries, Reader};
use crate::raft::testing::{
    acknowledged, entry, formed, has_followed, listing, voters, win_election, Cluster,
};
use crate::raft::{Config, Msg, Output, Peer};

const ANSWERING: fn(NodeId) -> bool = |_| true;

fn ids_of(node: &RaftNode) -> Vec<NodeId> {
    node.voters().collect()
}

fn leading(voting: &[NodeId], settings: &[NodeId]) -> RaftNode {
    let mut node = RaftNode::new(1, settings.to_vec(), Config::default());
    has_followed(&mut node, voting);
    win_election(&mut node);
    node
}

fn commit(node: &mut RaftNode) {
    let last = node.last_index();
    let voting: Vec<_> = node.voters().filter(|&id| id != node.id()).collect();
    for voter in voting {
        let answer = acknowledged(node, last);
        node.step(voter, answer);
    }
    assert_eq!(node.commit_index(), last);
}

#[test]
fn only_running_nodes_count_toward_the_majority() {
    let running = |voters: &'static [NodeId], up: &'static [NodeId]| {
        has_majority(voters.iter().copied(), |id| up.contains(&id))
    };
    assert!(running(&[1, 2, 3, 5], &[1, 2, 3]));
    assert!(
        !running(&[2, 3, 4, 5], &[1, 2, 3]),
        "넷 가운데 둘은 과반이 아니다"
    );
    assert!(!running(&[], &[1]));
}

#[test]
fn the_first_leader_needs_every_node_and_later_ones_a_majority() {
    let mut cluster = Cluster::new(3);
    let ticks = 4 * cluster.node(1).election_timeout_ceiling();
    let absent = HashSet::from([3]);
    for _ in 0..ticks {
        cluster.step_all(&absent);
    }
    assert_eq!(
        cluster.leader(),
        None,
        "새 노드들끼리 클러스터를 만들 수 있다"
    );
    while cluster.leader().is_none() {
        cluster.step_all(&HashSet::new());
    }
    let first = cluster.leader().unwrap();
    cluster.step_all(&HashSet::new());
    let absent = HashSet::from([first]);
    let left: Vec<_> = (1..=3).filter(|id| *id != first).collect();
    for _ in 0..ticks {
        cluster.step_all(&absent);
    }
    assert_eq!(cluster.leaders_in(&left).len(), 1);
}

#[test]
fn a_node_the_settings_add_follows_without_a_vote() {
    let mut node = leading(&[1, 2, 3], &[1, 2, 3, 4]);
    let last = node.propose(b"change").unwrap();
    let answer = acknowledged(&node, last);
    node.step(4, answer.clone());
    assert_eq!(node.matched(4), Some(last), "투표하지 않아도 받는다");
    assert_eq!(node.commit_index(), 0, "투표하지 않는 노드는 세지 않는다");
    node.step(2, answer);
    assert_eq!(node.commit_index(), last);

    let mut outside = RaftNode::new(4, vec![1, 2, 3, 4], Config::default());
    has_followed(&mut outside, &[1, 2, 3]);
    for _ in 0..3 * outside.election_timeout_ceiling() {
        assert!(
            outside.tick().is_empty(),
            "투표하지 않는 노드는 후보가 되지 않는다"
        );
    }
}

#[test]
fn votes_of_nodes_that_do_not_vote_are_not_counted() {
    let mut node = RaftNode::new(1, vec![1, 2, 3, 4], Config::default());
    has_followed(&mut node, &[1, 2, 3]);
    while node.pre_votes.is_none() {
        node.tick();
    }
    let term = node.term() + 1;
    let granted = true;
    assert!(node.step(4, Msg::PreVoteResp { term, granted }).is_empty());
    assert!(!node.step(2, Msg::PreVoteResp { term, granted }).is_empty());
    node.step(4, Msg::RequestVoteResp { term, granted });
    assert!(!node.is_leader());
    node.step(2, Msg::RequestVoteResp { term, granted });
    assert!(node.is_leader());
}

#[test]
fn a_leader_that_only_other_nodes_answer_steps_down() {
    let mut node = leading(&[1, 2, 3], &[1, 2, 3, 4]);
    for _ in 0..2 * node.election_timeout_ceiling() {
        let answer = acknowledged(&node, 0);
        node.step(4, answer);
        node.tick();
    }
    assert!(!node.is_leader());
}

#[test]
fn an_added_node_votes_once_the_leader_wrote_it() {
    let mut node = leading(&[1, 2, 4], &[1, 2, 3, 4]);
    let add = VoterChange::Add(3);
    let early = node.change_voters(add, ANSWERING).unwrap_err();
    assert!(early.contains("not agreed"), "{early}");
    commit(&mut node);
    let answer = acknowledged(&node, node.last_index());
    node.step(3, answer);

    let index = node.change_voters(add, ANSWERING).unwrap();
    assert_eq!(ids_of(&node), [1, 2, 3, 4]);
    assert_eq!(
        node.log.last().unwrap(),
        &voters(node.term(), index, &[1, 2, 3, 4])
    );
    let answer = acknowledged(&node, index);
    node.step(2, answer.clone());
    assert_eq!(node.commit_index(), index - 1, "넷이면 셋이 받아야 한다");
    let again = node.change_voters(VoterChange::Remove(4), ANSWERING);
    assert!(again.unwrap_err().contains("not agreed"));
    node.step(3, answer);
    assert_eq!(node.commit_index(), index);
    assert!(node
        .change_voters(VoterChange::Remove(4), ANSWERING)
        .is_ok());
    assert_eq!(ids_of(&node), [1, 2, 3]);
}

#[test]
fn a_node_joins_only_when_it_could_take_over() {
    let refused = |node: &mut RaftNode, id| {
        node.change_voters(VoterChange::Add(id), ANSWERING)
            .unwrap_err()
    };
    let mut node = leading(&[1, 2, 3], &[1, 2, 3, 4]);
    commit(&mut node);
    assert_eq!(refused(&mut node, 3), "Already a voting cluster node: 3");
    assert_eq!(refused(&mut node, 5), "Not listed in cluster_raft_peers: 5");
    assert_eq!(
        refused(&mut node, 4),
        "The node has not caught up with the leader yet: 4"
    );
    let behind = acknowledged(&node, node.last_index() - 1);
    node.step(4, behind);
    assert_eq!(
        refused(&mut node, 4),
        "The node has not caught up with the leader yet: 4"
    );

    for other in [4, 2] {
        let answer = acknowledged(&node, node.last_index());
        node.step(4, answer.clone());
        node.step(other, listing_others(answer));
        assert_eq!(
            refused(&mut node, 4),
            format!("cluster_raft_peers may list different nodes here and on node {other}")
        );
        let same = acknowledged(&node, node.last_index());
        node.step(other, same);
    }
    assert!(node.change_voters(VoterChange::Add(4), ANSWERING).is_ok());

    let mut follower = formed(1, vec![1, 2, 3], Config::default());
    assert_eq!(refused(&mut follower, 4), "This node is not the leader");
}

fn listing_others(mut answer: Msg) -> Msg {
    if let Msg::AppendEntriesResp { listed, .. } = &mut answer {
        *listed ^= 1;
    }
    answer
}

#[test]
fn only_a_leader_tells_what_the_others_have() {
    let mut node = leading(&[1, 2, 3], &[1, 2, 3]);
    commit(&mut node);
    let last = node.last_index();
    let known = |node: &RaftNode, id| (node.matched(id), node.lists_the_same(id));
    assert_eq!(known(&node, 2), (Some(last), Some(true)));
    let other = listing_others(acknowledged(&node, last));
    node.step(2, other);
    assert_eq!(known(&node, 2), (Some(last), Some(false)));
    assert_eq!(known(&node, 4), (None, None));

    let newer = Msg::RequestVoteResp {
        term: node.term() + 1,
        granted: false,
    };
    node.step(3, newer);
    assert!(!node.is_leader());
    assert_eq!(known(&node, 2), (None, None));
}

#[test]
fn a_new_leader_waits_for_each_running_node_to_tell_its_list() {
    let mut node = leading(&[1, 2, 3], &[1, 2, 3, 4]);
    for _ in 0..2 {
        let (term, granted) = (node.current_term + 1, false);
        node.step(2, Msg::RequestVoteResp { term, granted });
        win_election(&mut node);
        let answer = acknowledged(&node, node.last_index());
        node.step(2, answer.clone());
        node.step(4, answer.clone());
        assert_eq!(
            node.change_voters(VoterChange::Add(4), ANSWERING),
            Err("cluster_raft_peers may list different nodes here and on node 3".into())
        );
        node.step(3, answer);
    }
    assert!(node.change_voters(VoterChange::Add(4), ANSWERING).is_ok());
}

#[test]
fn a_voter_missing_from_the_settings_holds_nothing_and_a_node_without_a_vote_is_not_asked() {
    let mut node = leading(&[1, 2, 9], &[1, 2, 3]);
    let last = node.last_index();
    assert!(node.commit_index() < last, "아무도 받지 않은 항목");
    let answer = acknowledged(&node, last);
    node.step(3, answer.clone());
    assert!(node.commit_index() < last, "투표하지 않는 노드만 받은 항목");
    node.step(2, answer);
    assert_eq!(node.commit_index(), last);

    let mut candidate = RaftNode::new(1, vec![1, 2, 3], Config::default());
    has_followed(&mut candidate, &[1, 2, 9]);
    let asked = (0..=candidate.election_timeout_ceiling())
        .map(|_| candidate.tick())
        .find(|asked| !asked.is_empty());
    let asked: Vec<_> = asked.unwrap().iter().map(|output| output.to).collect();
    assert_eq!(asked, [2]);
}

#[test]
fn a_stopped_node_keeps_no_other_from_joining() {
    let mut node = leading(&[1, 2, 3], &[1, 2, 3, 4]);
    commit(&mut node);
    let answer = acknowledged(&node, node.last_index());
    node.step(4, answer.clone());
    node.step(3, listing_others(answer));
    let change = node.change_voters(VoterChange::Add(4), |id| id != 3);
    assert!(change.is_ok(), "{change:?}");
}

#[test]
fn a_change_that_leaves_too_few_answering_nodes_is_refused() {
    let mut node = leading(&[1, 2, 3], &[1, 2, 3]);
    commit(&mut node);
    let remove = |node: &mut RaftNode, id, up: &[NodeId]| {
        node.change_voters(VoterChange::Remove(id), |id| up.contains(&id))
            .map(|_| ids_of(node))
    };
    assert!(remove(&mut node, 2, &[2]).is_err());
    assert_eq!(
        remove(&mut node, 4, &[2]).unwrap_err(),
        "Not a voting cluster node: 4"
    );
    assert_eq!(remove(&mut node, 3, &[2]), Ok(vec![1, 2]));

    let mut alone = leading(&[1], &[1]);
    assert!(remove(&mut alone, 1, &[]).is_err(), "아무도 남지 않는다");
    assert_eq!(ids_of(&alone), [1]);
}

#[test]
fn a_removed_leader_leaves_after_its_removal_takes_effect() {
    let mut node = leading(&[1, 2, 3], &[1, 2, 3]);
    commit(&mut node);
    let index = node
        .change_voters(VoterChange::Remove(1), ANSWERING)
        .unwrap();
    node.mark_applied(index - 1).unwrap();
    let answer = acknowledged(&node, index);
    node.step(2, answer.clone());
    assert_eq!(node.commit_index(), index - 1, "자신은 이미 세지 않는다");
    node.step(3, answer);
    assert_eq!(node.commit_index(), index);
    assert!(node.is_leader(), "다른 노드에 알릴 때까지 이끈다");
    node.mark_applied(index).unwrap();
    assert!(!node.is_leader());
    assert_eq!(node.leader(), None);
    for _ in 0..3 * node.election_timeout_ceiling() {
        assert!(node.tick().is_empty());
    }
}

#[test]
fn a_removed_node_and_a_replacement_never_leave_the_cluster_leaderless() {
    let mut cluster = Cluster::joining(4, &[1, 2, 3]);
    let none = HashSet::new();
    let lead = |cluster: &mut Cluster, dropped: &HashSet<NodeId>| {
        for _ in 0..200 {
            cluster.step_all(dropped);
            let up: Vec<_> = (1..=4).filter(|id| !dropped.contains(id)).collect();
            if let [leader] = cluster.leaders_in(&up)[..] {
                let node = cluster.node(leader);
                if node.commit_index() == node.last_index() {
                    return leader;
                }
            }
        }
        panic!("리더가 없다");
    };
    let apply = |cluster: &mut Cluster| {
        for node in &mut cluster.nodes {
            node.mark_applied(node.commit_index()).unwrap();
        }
    };
    let leader = lead(&mut cluster, &none);
    cluster.step_all(&none);
    for change in [VoterChange::Add(4), VoterChange::Remove(leader)] {
        let node = cluster.node_mut(leader);
        node.change_voters(change, ANSWERING).unwrap();
        let end = node.last_index();
        while cluster.nodes.iter().any(|node| node.commit_index() < end) {
            cluster.step_all(&none);
        }
        apply(&mut cluster);
    }
    let next = lead(&mut cluster, &none);
    assert_ne!(next, leader);
    let left: Vec<_> = (1..=4).filter(|id| *id != leader).collect();
    for id in &left {
        assert_eq!(ids_of(cluster.node(*id)), left);
    }
    let gone = HashSet::from([leader, *left.iter().find(|id| **id != next).unwrap()]);
    assert_eq!(
        lead(&mut cluster, &gone),
        next,
        "남은 셋 가운데 둘이면 과반이다"
    );
}

#[test]
fn an_overwritten_change_gives_the_earlier_voters_back() {
    let mut node = formed(1, vec![1, 2, 3], Config::default());
    let mut append = |leader, prev_log_index, prev_log_term, entries| {
        let append = Msg::AppendEntries {
            term: leader,
            leader,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit: 0,
        };
        node.step(leader, append);
        ids_of(&node)
    };
    let added = vec![entry(2, 2, b"a".to_vec()), voters(2, 3, &[1, 2, 3, 4])];
    assert_eq!(
        append(2, 1, 1, added),
        [1, 2, 3, 4],
        "커밋하기 전에도 따른다"
    );
    let other = vec![entry(3, 3, Vec::new())];
    assert_eq!(append(3, 2, 2, other), [1, 2, 3]);
}

#[test]
fn a_snapshot_carries_who_votes() {
    let mut node = leading(&[1, 2], &[1, 2, 3]);
    commit(&mut node);
    let answer = acknowledged(&node, node.last_index());
    node.step(3, answer);
    node.change_voters(VoterChange::Add(3), ANSWERING).unwrap();
    commit(&mut node);
    let late = node
        .change_voters(VoterChange::Remove(2), ANSWERING)
        .unwrap();
    node.mark_applied(late - 1).unwrap();
    node.compact(b"state".to_vec()).unwrap();
    let snapshot = node.snapshot().unwrap();
    assert_eq!(snapshot.state(), b"state");
    assert_eq!(snapshot.voters_data(), listing(&[1, 2, 3]));
    assert_eq!(ids_of(&node), [1, 3], "덮이지 않은 항목이 이긴다");

    commit(&mut node);
    node.mark_applied(late).unwrap();
    node.compact(b"later".to_vec()).unwrap();
    assert_eq!(ids_of(&node), [1, 3]);
    node.propose(b"x").unwrap();
    commit(&mut node);
    node.mark_applied(node.last_index()).unwrap();
    node.compact(b"last".to_vec()).unwrap();
    assert_eq!(
        ids_of(&node),
        [1, 3],
        "목록이 없는 구간은 앞 스냅샷을 잇는다"
    );

    let mut empty = RaftNode::new(3, vec![1, 2, 3, 4], Config::default());
    assert_eq!(ids_of(&empty), [1, 2, 3, 4], "아직 클러스터가 없다");
    *node.peer_mut(3).unwrap() = Peer::new(3);
    let request = node.append_for(node.peer(3).unwrap());
    empty.step(1, request.msg);
    let snapshot = empty.pending_snapshot().unwrap();
    empty.finish_snapshot_install(snapshot).unwrap();
    assert_eq!(ids_of(&empty), [1, 3]);
}

#[test]
fn the_settings_of_a_restarted_node_do_not_change_who_votes() {
    let dir = ScratchDir::new();
    let start = |ids: &[NodeId]| {
        let path = dir.join("node.state");
        RaftNode::new_persistent(1, ids.to_vec(), Config::default(), path).unwrap()
    };
    let mut node = start(&[1, 2]);
    assert_eq!(ids_of(&node), [1, 2]);
    drop(node);
    node = start(&[1]);
    assert_eq!(ids_of(&node), [1], "리더가 없던 클러스터는 설정을 따른다");
    win_election(&mut node);
    drop(node);
    assert_eq!(ids_of(&start(&[1, 2, 3])), [1]);
}

#[test]
fn a_node_that_does_not_vote_does_not_limit_a_change() {
    let mut node = leading(&[1, 2, 3], &[1, 2, 3, 4]);
    let answer = |capacity| Msg::AppendEntriesResp {
        term: 2,
        success: true,
        match_index: 0,
        capacity,
        listed: 0,
    };
    node.step(4, answer(100));
    assert!(node.check_state(200).is_ok());
    node.step(3, answer(100));
    assert!(node.check_state(200).is_err());
}

#[test]
fn malformed_voter_lists_are_refused() {
    assert!(well_formed(&listing(&[1, 2, 9])));
    let mut torn = listing(&[1, 2]);
    torn.pop();
    for (bytes, why) in [
        (Vec::new(), "빈 목록"),
        (listing(&[0, 1]), "번호 0"),
        (listing(&[2, 1]), "내림차순"),
        (listing(&[1, 1]), "중복"),
        (torn, "잘린 번호"),
    ] {
        assert!(!well_formed(&bytes), "{why}");
        let mut log = Vec::new();
        put_entries(
            &mut log,
            &[LogEntry {
                data: bytes.clone(),
                ..voters(1, 1, &[1])
            }],
        );
        assert!(Reader::new(&log).entries().is_none(), "{why}");
        let snapshot = Snapshot::new(1, 1, b"state".to_vec(), &bytes);
        assert_eq!(Snapshot::read(1, 1, snapshot.data.clone()), None, "{why}");
        let mut node = RaftNode::new(2, vec![1, 2], Config::default());
        let install = Msg::InstallSnapshot {
            term: 1,
            leader: 1,
            last_included_index: 1,
            last_included_term: 1,
            offset: 0,
            data: snapshot.data,
            done: true,
        };
        let answers: Vec<Output> = node.step(1, install);
        assert!(answers.is_empty() && node.fatal_error().is_some(), "{why}");
    }
    for data in [vec![0; 3], u32::MAX.to_be_bytes().to_vec()] {
        assert_eq!(Snapshot::read(1, 1, data), None);
    }
}
