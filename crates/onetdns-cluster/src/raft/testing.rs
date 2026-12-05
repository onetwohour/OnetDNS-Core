//! The simulated cluster and the election helper that the tests of several modules share.

use std::collections::HashSet;

use crate::raft::{Config, Msg, NodeId, RaftNode};

pub(super) struct Cluster {
    pub(super) nodes: Vec<RaftNode>,
}

impl Cluster {
    pub(super) fn new(count: u64) -> Self {
        let ids: Vec<u64> = (1..=count).collect();
        Self {
            nodes: ids
                .iter()
                .map(|id| RaftNode::new(*id, ids.clone(), Config::default()))
                .collect(),
        }
    }

    pub(super) fn idx(&self, id: NodeId) -> usize {
        (id - 1) as usize
    }

    pub(super) fn step_all(&mut self, dropped: &HashSet<NodeId>) {
        let mut queue = Vec::new();
        for node in &mut self.nodes {
            if !dropped.contains(&node.id()) {
                queue.extend(node.tick().into_iter().map(|out| (node.id(), out)));
            }
        }
        for _ in 0..100 {
            if queue.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for (from, output) in queue.drain(..) {
                if dropped.contains(&from) || dropped.contains(&output.to) {
                    continue;
                }
                let index = self.idx(output.to);
                next.extend(
                    self.nodes[index]
                        .step(from, output.msg)
                        .into_iter()
                        .map(|out| (output.to, out)),
                );
            }
            queue = next;
        }
    }

    pub(super) fn leader(&self) -> Option<NodeId> {
        let leaders: Vec<_> = self
            .nodes
            .iter()
            .filter(|node| node.is_leader())
            .map(RaftNode::id)
            .collect();
        if leaders.len() == 1 {
            Some(leaders[0])
        } else {
            None
        }
    }

    pub(super) fn step_partitioned(&mut self, groups: &[Vec<NodeId>]) {
        let group_of = |id: NodeId| groups.iter().position(|g| g.contains(&id));
        let mut queue = Vec::new();
        for node in &mut self.nodes {
            queue.extend(node.tick().into_iter().map(|out| (node.id(), out)));
        }
        for _ in 0..100 {
            if queue.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for (from, output) in queue.drain(..) {
                if group_of(from) != group_of(output.to) {
                    continue;
                }
                let index = self.idx(output.to);
                next.extend(
                    self.nodes[index]
                        .step(from, output.msg)
                        .into_iter()
                        .map(|out| (output.to, out)),
                );
            }
            queue = next;
        }
    }

    pub(super) fn node(&self, id: NodeId) -> &RaftNode {
        &self.nodes[self.idx(id)]
    }

    pub(super) fn node_mut(&mut self, id: NodeId) -> &mut RaftNode {
        let index = self.idx(id);
        &mut self.nodes[index]
    }

    pub(super) fn leaders_in(&self, ids: &[NodeId]) -> Vec<NodeId> {
        ids.iter()
            .copied()
            .filter(|id| self.node(*id).is_leader())
            .collect()
    }
}

/// Ticks until the node asks for pre-votes, grants one, and returns the vote request that follows.
pub(super) fn tick_until_vote_request(node: &mut RaftNode) -> Msg {
    for _ in 0..=node.election_timeout_ceiling() {
        for output in node.tick() {
            if let Msg::PreVote { term, .. } = output.msg {
                let replies = node.step(
                    output.to,
                    Msg::PreVoteResp {
                        term,
                        granted: true,
                    },
                );
                if let Some(request) = replies
                    .into_iter()
                    .find(|reply| matches!(reply.msg, Msg::RequestVote { .. }))
                {
                    return request.msg;
                }
            }
        }
    }
    panic!("선거 타임아웃 안에 투표 요청을 보내지 않았다");
}
