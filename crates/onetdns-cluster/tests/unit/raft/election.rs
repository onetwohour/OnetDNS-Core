use super::*;
use onetdns_core::test_scratch::ScratchDir;

use crate::raft::log::Log;
use crate::raft::testing::{
    entry, formed, tick_until_vote_request, vote_request, win_election, Cluster,
};
use crate::raft::Config;

fn elect(cluster: &mut Cluster) -> NodeId {
    let none = HashSet::new();
    for _ in 0..200 {
        cluster.step_all(&none);
        if cluster.leader().is_some() {
            break;
        }
    }
    let leader = cluster.leader().expect("리더 선출");
    for _ in 0..20 {
        cluster.step_all(&none);
    }
    leader
}

#[test]
fn an_isolated_node_rejoins_without_unseating_the_leader() {
    let mut cluster = Cluster::new(3);
    let leader = elect(&mut cluster);
    let term = cluster.node(leader).term();
    let isolated = (1..=3).find(|id| *id != leader).unwrap();
    let rest: Vec<NodeId> = (1..=3).filter(|id| *id != isolated).collect();
    for _ in 0..300 {
        cluster.step_partitioned(&[vec![isolated], rest.clone()]);
    }
    assert_eq!(
        cluster.node(isolated).term(),
        term,
        "고립된 노드가 term을 올렸다"
    );

    cluster.node_mut(leader).propose(b"after").unwrap();
    let none = HashSet::new();
    for _ in 0..100 {
        cluster.step_all(&none);
    }
    assert_eq!(
        cluster.leader(),
        Some(leader),
        "돌아온 노드 때문에 리더가 바뀌었다"
    );
    assert_eq!(
        cluster.node(leader).term(),
        term,
        "돌아온 노드 때문에 term이 올랐다"
    );
    assert_eq!(
        cluster.node(isolated).commit_index(),
        cluster.node(leader).commit_index(),
        "돌아온 노드가 커밋을 따라잡지 못했다"
    );
}

#[test]
fn a_leader_that_no_majority_answers_steps_down() {
    let mut cluster = Cluster::new(3);
    let leader = elect(&mut cluster);
    let others: Vec<NodeId> = (1..=3).filter(|id| *id != leader).collect();
    for _ in 0..100 {
        cluster.step(|_| true, |from, to| (from, to) != (others[0], leader));
        assert!(
            cluster.node(leader).is_leader(),
            "한 노드만 답해도 과반이다"
        );
    }
    for _ in 0..100 {
        cluster.step(|_| true, |_, to| to != leader);
    }
    assert!(!cluster.node(leader).is_leader());
    assert_eq!(cluster.leaders_in(&others).len(), 1);

    let none = HashSet::new();
    for _ in 0..100 {
        cluster.step_all(&none);
    }
    assert_eq!(cluster.leader(), cluster.node(leader).leader());
}

#[test]
fn a_follower_that_hears_its_leader_refuses_pre_votes() {
    let mut cluster = Cluster::new(3);
    let leader = elect(&mut cluster);
    let term = cluster.node(leader).term();
    let follower = (1..=3).find(|id| *id != leader).unwrap();
    let asker = (1..=3).find(|id| *id != leader && *id != follower).unwrap();
    let request = Msg::PreVote {
        term: term + 1,
        last_log_index: cluster.node(asker).last_index(),
        last_log_term: cluster.node(asker).last_log_term(),
    };
    let replies = cluster.node_mut(follower).step(asker, request);
    assert!(
        matches!(
            replies.as_slice(),
            [Output {
                msg: Msg::PreVoteResp { granted: false, term: replied },
                ..
            }] if *replied == term
        ),
        "리더가 살아 있는데 사전 투표에 동의했다: {replies:?}"
    );
    assert_eq!(
        cluster.node(follower).term(),
        term,
        "사전 투표가 term을 바꿨다"
    );
}

#[test]
fn a_refused_pre_vote_passes_on_the_higher_term() {
    let mut cluster = Cluster::new(3);
    let entries = |count: u64| {
        let entries = (1..=count).map(|index| entry(5, index, Vec::new()));
        Log::stored(entries.collect())
    };
    cluster.node_mut(1).current_term = 5;
    cluster.node_mut(1).log = entries(3);
    cluster.node_mut(2).current_term = 7;
    cluster.node_mut(2).log = entries(2);
    for _ in 0..300 {
        cluster.step_partitioned(&[vec![1, 2], vec![3]]);
        if cluster.leaders_in(&[1, 2]).len() == 1 {
            break;
        }
    }
    assert_eq!(
        cluster.leaders_in(&[1, 2]),
        vec![1],
        "로그가 최신인 노드가 리더가 되어야 한다"
    );
    assert!(cluster.node(1).term() > 7);
}

#[test]
fn hearing_the_leader_drops_the_pre_vote_under_way() {
    let mut cluster = Cluster::new(3);
    let leader = elect(&mut cluster);
    let term = cluster.node(leader).term();
    let node = (1..=3).find(|id| *id != leader).unwrap();
    let voter = (1..=3).find(|id| *id != leader && *id != node).unwrap();
    for _ in 0..=cluster.node(node).election_timeout_ceiling() {
        if !cluster.node_mut(node).tick().is_empty() {
            break;
        }
    }
    let Some((asked, _)) = cluster.node(node).pre_votes.clone() else {
        panic!("선거 시한 안에 사전 투표를 묻지 않았다");
    };
    let mut heartbeat = None;
    for _ in 0..=cluster.node(leader).election_timeout_ceiling() {
        heartbeat = cluster
            .node_mut(leader)
            .tick()
            .into_iter()
            .find(|output| output.to == node);
        if heartbeat.is_some() {
            break;
        }
    }
    let heartbeat = heartbeat.expect("리더가 하트비트를 보내지 않았다");
    cluster.node_mut(node).step(leader, heartbeat.msg);

    let replies = cluster.node_mut(node).step(
        voter,
        Msg::PreVoteResp {
            term: asked,
            granted: true,
        },
    );
    assert!(
        replies.is_empty(),
        "늦게 온 동의로 선거를 시작했다: {replies:?}"
    );
    assert_eq!(cluster.node(node).term(), term);
    assert_eq!(cluster.node(node).leader(), Some(leader));
}

#[test]
fn a_later_term_ends_what_the_earlier_one_had_under_way() {
    let node = || formed(1, vec![1, 2, 3], Config::default());
    let refused = |answers: Vec<Output>| {
        matches!(
            answers.as_slice(),
            [Output {
                to: 3,
                msg: Msg::RequestVoteResp {
                    term: 9,
                    granted: false
                }
            }]
        )
    };

    let mut led = node();
    led.step(
        2,
        Msg::AppendEntries {
            term: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: Vec::new(),
            leader_commit: 0,
        },
    );
    assert_eq!(led.leader(), Some(2));
    assert!(refused(led.step(3, vote_request(9))));
    assert_eq!(led.leader(), None);

    let mut asking = node();
    while asking.pre_votes.is_none() {
        asking.tick();
        assert!(asking.election_elapsed <= asking.election_timeout_ceiling());
    }
    assert!(refused(asking.step(3, vote_request(9))));
    let late = Msg::PreVoteResp {
        term: 2,
        granted: true,
    };
    assert!(asking.step(2, late).is_empty());
    assert_eq!(asking.term(), 9);

    let mut leading = node();
    win_election(&mut leading);
    for _ in 1..leading.election_timeout_ceiling() {
        leading.tick();
    }
    assert!(leading.is_leader());
    assert!(refused(leading.step(3, vote_request(9))));
    assert!(!leading.is_leader());
    assert!(
        leading.tick().is_empty(),
        "물러난 리더가 선거 시한을 새로 재지 않았다"
    );
}

#[test]
fn a_stopped_node_neither_answers_nor_moves_to_a_later_term() {
    let mut node = formed(1, vec![1, 2, 3], Config::default());
    node.fail_stop("the disk is gone");
    assert!(node.step(3, vote_request(9)).is_empty());
    assert_eq!(node.term(), 1);
}

#[test]
fn new_leader_noop_commits_inherited_entry_without_client_proposal() {
    let mut candidate = RaftNode::new(1, vec![1, 2, 3], Config::default());
    candidate.current_term = 1;
    candidate.log.push(entry(1, 1, b"inherited".to_vec()));
    let mut voter = RaftNode::new(2, vec![1, 2, 3], Config::default());

    let request = candidate
        .start_election()
        .into_iter()
        .find(|output| output.to == 2)
        .unwrap();
    let vote = voter.step(1, request.msg).pop().unwrap();
    let mut queue: Vec<(NodeId, Output)> = candidate
        .step(2, vote.msg)
        .into_iter()
        .map(|output| (1, output))
        .filter(|(_, output)| output.to == 2)
        .collect();
    for _ in 0..10 {
        let Some((from, output)) = queue.pop() else {
            break;
        };
        let responses = if output.to == 2 {
            voter.step(from, output.msg)
        } else {
            candidate.step(from, output.msg)
        };
        let sender = output.to;
        queue.extend(
            responses
                .into_iter()
                .map(|response| (sender, response))
                .filter(|(_, response)| response.to == 1 || response.to == 2),
        );
    }

    assert!(candidate.is_leader());
    assert_eq!(candidate.last_index(), 2);
    assert_eq!(candidate.commit_index(), 2);
    assert_eq!(*candidate.next_committed()[0].data, *b"inherited");
    candidate.mark_applied(1).unwrap();
    assert!(candidate.next_committed()[0].data.is_empty());
}

#[test]
fn compacted_nodes_compare_logs_by_snapshot_term() {
    let mut cluster = Cluster::new(3);
    let mut dropped = HashSet::new();
    for _ in 0..200 {
        cluster.step_all(&dropped);
        if cluster.leader().is_some() {
            break;
        }
    }
    let leader = cluster.leader().expect("리더 선출");
    for _ in 0..20 {
        cluster.step_all(&dropped);
    }
    let lagging = (1..=3).find(|id| *id != leader).expect("뒤처질 노드");
    let follower = (1..=3)
        .find(|id| *id != leader && *id != lagging)
        .expect("따라가는 노드");
    assert!(
        cluster.node(lagging).last_index() >= 1,
        "뒤처질 노드도 새 리더의 첫 항목은 받았다"
    );

    dropped.insert(lagging);
    for value in [b"one".as_slice(), b"two", b"three"] {
        cluster.node_mut(leader).propose(value).unwrap();
    }
    for _ in 0..20 {
        cluster.step_all(&dropped);
    }
    for id in [leader, follower] {
        let node = cluster.node_mut(id);
        let committed = node.commit_index();
        assert_eq!(
            node.last_index(),
            committed,
            "다수파는 모든 항목을 커밋했다"
        );
        node.mark_applied(committed).unwrap();
        node.compact(b"state".to_vec()).unwrap();
        assert_eq!(node.retained_log_len(), 0, "적용한 항목을 모두 압축했다");
    }
    assert!(cluster.node(lagging).last_index() < cluster.node(follower).last_index());

    let stale_request = tick_until_vote_request(cluster.node_mut(lagging));
    let replies = cluster.node_mut(follower).step(lagging, stale_request);
    assert!(
        matches!(
            replies.as_slice(),
            [Output {
                msg: Msg::RequestVoteResp { granted: false, .. },
                ..
            }]
        ),
        "커밋된 항목을 놓친 후보에게 표를 주면 안 된다: {replies:?}"
    );

    let request = tick_until_vote_request(cluster.node_mut(follower));
    let replies = cluster.node_mut(lagging).step(follower, request);
    assert!(
        matches!(
            replies.as_slice(),
            [Output {
                msg: Msg::RequestVoteResp { granted: true, .. },
                ..
            }]
        ),
        "압축한 노드도 로그가 더 최신이면 표를 받아야 한다: {replies:?}"
    );
}

#[test]
fn restarted_compacted_node_requests_votes_with_snapshot_term() {
    let dir = ScratchDir::new();
    let path = dir.join("raft.state");

    let mut node =
        RaftNode::new_persistent(1, vec![1, 2, 3], Config::default(), path.clone()).unwrap();
    node.current_term = 3;
    let entries = (1..=4).map(|index| entry(3, index, vec![index as u8]));
    node.log = Log::stored(entries.collect());
    node.commit_index = 4;
    node.last_applied = 4;
    node.compact(b"state".to_vec()).unwrap();
    drop(node);

    let mut restored = RaftNode::new_persistent(1, vec![1, 2, 3], Config::default(), path).unwrap();
    assert_eq!(
        restored.retained_log_len(),
        0,
        "압축한 항목은 다시 읽지 않는다"
    );
    let request = tick_until_vote_request(&mut restored);
    assert!(
        matches!(
            request,
            Msg::RequestVote {
                last_log_index: 4,
                last_log_term: 3,
                ..
            }
        ),
        "투표 요청에 스냅숏의 위치와 임기가 실려야 한다: {request:?}"
    );
}
