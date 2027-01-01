use std::time::Instant;

use onetdns_core::json::{array, escape, nullable};
use onetdns_core::MutexExt;

use super::{RaftHandle, Shared};
use crate::raft::{has_majority, NodeId, Role};

impl RaftHandle {
    pub fn status_json(&self, backend: &str, listeners: usize) -> String {
        let shared = &*self.shared;
        let node = shared.node.lock_recover();
        let role = match node.role() {
            Role::Leader => "leader",
            Role::Candidate => "candidate",
            Role::Follower => "follower",
        };
        let fatal = nullable(node.fatal_error().map(escape));
        let healthy = node.fatal_error().is_none();
        let leader = node.leader();
        let leading = node.is_leader();
        let health = |id| {
            let (heard, expected) = (shared.hears(id), leading || leader == Some(id));
            json_bool((heard || expected).then_some(heard))
        };
        let voters: Vec<_> = node.voters().collect();
        let keeps_majority = |removed: NodeId| {
            let left = voters.iter().copied().filter(|&id| id != removed);
            let up = |id| id == node.id() || shared.hears(id);
            let removable = leading && voters.contains(&removed);
            json_bool(removable.then(|| has_majority(left, up)))
        };
        let unlisted = |id: &NodeId| *id != node.id() && !shared.peers.contains_key(id);
        let mut peers: Vec<_> = shared.peers.keys().copied().collect();
        peers.extend(voters.iter().copied().filter(unlisted));
        peers.sort_unstable();
        let peers = array(&peers, |&id, out| {
            let healthy = health(id);
            let role = if leader == Some(id) {
                "leader"
            } else {
                "member"
            };
            let version = nullable(shared.contacts.version(id).map(escape));
            write!(
                out,
                "{{\"id\":{id},\"url\":{},\"healthy\":{healthy},\"role\":\"{role}\",\"votes\":{},\"same_peers\":{},\"rtt_ms\":null,\"match_index\":{},\"majority_without\":{},\"version\":{version}}}",
                    nullable(shared.peers.get(&id).map(|peer| escape(peer.address))),
                    voters.contains(&id),
                    json_bool(node.lists_the_same(id)),
                    nullable(node.matched(id)),
                    keeps_majority(id),
                )
        });
        format!(
            "{{\"self\":{{\"id\":{},\"role\":\"{role}\",\"backend\":{},\"listeners\":{listeners},\"leader\":{},\"term\":{},\"commit_index\":{},\"last_applied\":{},\"last_index\":{},\"snapshot_index\":{},\"retained_log_entries\":{},\"voters\":{},\"majority_without\":{},\"fatal\":{fatal},\"healthy\":{healthy},\"version\":{}}},\"peers\":{peers}}}",
            node.id(),
            escape(backend),
            nullable(leader),
            node.term(),
            node.commit_index(),
            node.last_applied(),
            node.last_index(),
            node.snapshot_index(),
            node.retained_log_len(),
            array(&voters, |voter, out| write!(out, "{voter}")),
            keeps_majority(node.id()),
            escape(shared.version),
        )
    }
}

fn json_bool(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    }
}

impl Shared {
    pub(super) fn hears(&self, peer: NodeId) -> bool {
        self.contacts
            .within(peer, self.contact_window, Instant::now())
    }
}
