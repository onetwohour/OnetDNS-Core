use std::collections::HashSet;

use crate::raft::log::Log;
use crate::raft::{Config, Kind, LogEntry, Msg, NodeId, RaftNode};

pub(crate) const PART: usize = 256;

pub(crate) const CAPACITY: usize = 64 * PART;

pub(crate) fn entry(term: u64, index: u64, data: Vec<u8>) -> LogEntry {
    LogEntry {
        term,
        index,
        kind: Kind::End,
        data,
    }
}

pub(crate) fn voters(term: u64, index: u64, ids: &[NodeId]) -> LogEntry {
    LogEntry {
        kind: Kind::Voters,
        ..entry(term, index, listing(ids))
    }
}

pub(crate) fn listing(ids: &[NodeId]) -> Vec<u8> {
    ids.iter().flat_map(|id| id.to_be_bytes()).collect()
}

pub(crate) fn formed(id: NodeId, ids: Vec<NodeId>, cfg: Config) -> RaftNode {
    let mut node = RaftNode::new(id, ids.clone(), cfg);
    has_followed(&mut node, &ids);
    node
}

pub(crate) fn has_followed(node: &mut RaftNode, voting: &[NodeId]) {
    node.current_term = 1;
    node.log = Log::stored(vec![voters(1, 1, voting)]);
}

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

    pub(super) fn joining(count: u64, voting: &[NodeId]) -> Self {
        let mut cluster = Self::new(count);
        for &id in voting {
            has_followed(cluster.node_mut(id), voting);
        }
        cluster
    }

    pub(super) fn idx(&self, id: NodeId) -> usize {
        (id - 1) as usize
    }

    pub(super) fn step_all(&mut self, dropped: &HashSet<NodeId>) {
        let up = |id| !dropped.contains(&id);
        self.step(up, |from, to| up(from) && up(to));
    }

    pub(super) fn step_partitioned(&mut self, groups: &[Vec<NodeId>]) {
        let group_of = |id: NodeId| groups.iter().position(|g| g.contains(&id));
        self.step(|_| true, |from, to| group_of(from) == group_of(to));
    }

    pub(super) fn step(
        &mut self,
        up: impl Fn(NodeId) -> bool,
        passes: impl Fn(NodeId, NodeId) -> bool,
    ) {
        let mut queue = Vec::new();
        for node in self.nodes.iter_mut().filter(|node| up(node.id())) {
            queue.extend(node.tick().into_iter().map(|out| (node.id(), out)));
        }
        for _ in 0..100 {
            if queue.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for (from, output) in queue.drain(..) {
                if !passes(from, output.to) {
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

pub(super) fn acknowledged(node: &RaftNode, match_index: u64) -> Msg {
    Msg::AppendEntriesResp {
        term: node.term(),
        success: true,
        match_index,
        capacity: CAPACITY as u64,
        listed: node.listed_digest,
    }
}

/// The sender holds nothing, so a node with a log refuses it.
pub(super) fn vote_request(term: u64) -> Msg {
    Msg::RequestVote {
        term,
        last_log_index: 0,
        last_log_term: 0,
    }
}

pub(super) fn win_election(node: &mut RaftNode) {
    if node.voters().len() == 1 {
        for _ in 0..=node.election_timeout_ceiling() {
            node.tick();
        }
        return assert!(node.is_leader());
    }
    let Msg::RequestVote { term, .. } = tick_until_vote_request(node) else {
        unreachable!();
    };
    let voters: Vec<_> = node.voters().filter(|&id| id != node.id()).collect();
    for voter in voters {
        let granted = true;
        node.step(voter, Msg::RequestVoteResp { term, granted });
    }
    assert!(node.is_leader(), "표를 받고도 리더가 되지 못했다");
}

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
