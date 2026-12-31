//! Majorities overlap only when one node changes at a time; no node can check the others.

use super::{NodeId, RaftNode};

impl RaftNode {
    pub fn voters(&self) -> Vec<NodeId> {
        let mut voters: Vec<NodeId> = self
            .peers
            .iter()
            .map(|peer| peer.id)
            .chain([self.id])
            .collect();
        voters.sort_unstable();
        voters
    }

    pub fn matched(&self, peer: NodeId) -> Option<u64> {
        self.peer(peer)
            .filter(|_| self.is_leader())
            .map(|peer| peer.matched)
    }
}

pub(crate) fn majority_without(
    voters: &[NodeId],
    removed: NodeId,
    up: impl Fn(NodeId) -> bool,
) -> bool {
    let left = voters.len().saturating_sub(1);
    let running = voters.iter().filter(|&&id| id != removed && up(id)).count();
    left > 0 && running > left / 2
}

pub(super) fn check_voter_change(recorded: &[NodeId], voters: &[NodeId]) -> Result<(), String> {
    let added = missing_from(recorded, voters);
    let removed = missing_from(voters, recorded);
    if added.len() + removed.len() <= 1 {
        return Ok(());
    }
    Err(format!(
        "The Raft nodes differ from those of the last start by more than one (added: {}; removed: \
         {}). Add or remove one node at a time, and start every node with each change before the \
         next; otherwise two leaders could be elected in one term",
        list(&added),
        list(&removed)
    ))
}

fn missing_from(set: &[NodeId], from: &[NodeId]) -> Vec<NodeId> {
    from.iter()
        .copied()
        .filter(|id| set.binary_search(id).is_err())
        .collect()
}

fn list(ids: &[NodeId]) -> String {
    if ids.is_empty() {
        return "none".into();
    }
    ids.iter()
        .map(NodeId::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
#[path = "../../tests/unit/raft/voters.rs"]
mod tests;
