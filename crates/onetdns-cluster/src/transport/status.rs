//! The status the management API shows.

use std::time::Duration;

use onetdns_core::json::escape;
use onetdns_core::MutexExt;

use super::RaftHandle;
use crate::raft::{majority_without, NodeId, Role};

impl RaftHandle {
    pub fn status_json(&self, backend: &str, listeners: usize) -> String {
        let shared = &*self.shared;
        let node = shared.node.lock_recover();
        let role = match node.role() {
            Role::Leader => "leader",
            Role::Candidate => "candidate",
            Role::Follower => "follower",
        };
        let fatal = node.fatal_error().map_or_else(|| "null".into(), escape);
        let healthy = node.fatal_error().is_none();
        let leader = node.leader();
        let leading = node.is_leader();
        let heard = |id: NodeId| {
            peer_health(
                shared.contacts.since(id),
                shared.contact_window,
                leading || leader == Some(id),
            )
        };
        let voters = node.voters();
        // Only the leader hears from every node.
        let keeps_majority = |removed: NodeId| {
            let up = |id: NodeId| id == node.id() || heard(id) == Some(true);
            json_bool(leading.then(|| majority_without(&voters, removed, up)))
        };
        let mut peers: Vec<_> = shared.peers.iter().collect();
        peers.sort_unstable_by_key(|(id, _)| **id);
        let peers = peers
            .into_iter()
            .map(|(&id, peer)| {
                let healthy = json_bool(heard(id));
                let role = if leader == Some(id) { "leader" } else { "member" };
                let version = shared
                    .contacts
                    .version(id)
                    .map_or_else(|| "null".into(), |version| escape(&version));
                format!(
                    "{{\"id\":{id},\"url\":\"{}\",\"healthy\":{healthy},\"role\":\"{role}\",\"rtt_ms\":null,\"match_index\":{},\"majority_without\":{},\"version\":{version}}}",
                    peer.address,
                    json_number(node.matched(id)),
                    keeps_majority(id),
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"self\":{{\"id\":{},\"role\":\"{role}\",\"backend\":{},\"listeners\":{listeners},\"leader\":{},\"term\":{},\"commit_index\":{},\"last_applied\":{},\"last_index\":{},\"snapshot_index\":{},\"retained_log_entries\":{},\"voters\":[{}],\"majority_without\":{},\"fatal\":{fatal},\"healthy\":{healthy},\"version\":{}}},\"peers\":[{peers}]}}",
            node.id(),
            escape(backend),
            json_number(leader),
            node.term(),
            node.commit_index(),
            node.last_applied(),
            node.last_index(),
            node.snapshot_index(),
            node.retained_log_len(),
            voters
                .iter()
                .map(NodeId::to_string)
                .collect::<Vec<_>>()
                .join(","),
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

fn json_number(value: Option<u64>) -> String {
    value.map_or_else(|| "null".into(), |value| value.to_string())
}

/// `expected` says whether the peer should be sending to us steadily: the leader hears from every
/// follower, a follower only from the leader. Returns `None` when a silent peer has no reason to
/// send, so nothing can be told.
fn peer_health(since: Option<Duration>, window: Duration, expected: bool) -> Option<bool> {
    match since {
        Some(age) if age <= window => Some(true),
        _ if expected => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// A silent peer with no reason to send is not dead and must stay unknown.
    fn peer_health_follows_authenticated_contact() {
        let window = Duration::from_millis(400);
        let recent = Some(Duration::from_millis(50));
        let old = Some(Duration::from_secs(5));
        assert_eq!(peer_health(recent, window, true), Some(true));
        assert_eq!(peer_health(recent, window, false), Some(true));
        assert_eq!(peer_health(old, window, true), Some(false));
        assert_eq!(peer_health(None, window, true), Some(false));
        assert_eq!(peer_health(old, window, false), None);
        assert_eq!(peer_health(None, window, false), None);
    }
}
