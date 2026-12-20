//! The voters: this node and its peers. Each node's config lists them, outside the log, and a node
//! refuses to start with voters more than one node away from those it last started with. Old and
//! new majorities overlap only if every node takes the same change before the next one. No node can
//! check that, so configs that disagree can still elect two leaders in one term.

use super::{NodeId, RaftNode};

impl RaftNode {
    /// This node and its peers, ascending.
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

    /// On the leader, the last entry `peer`'s log is known to share.
    pub fn matched(&self, peer: NodeId) -> Option<u64> {
        self.peer(peer)
            .filter(|_| self.is_leader())
            .map(|peer| peer.matched)
    }
}

/// Whether the voters left once `removed` goes still have a majority among those `up` says are
/// running, so the cluster keeps committing.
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

/// The nodes of `from` that `set` lacks.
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
mod tests {
    use super::*;

    #[test]
    fn only_running_nodes_left_after_a_removal_count_toward_the_majority() {
        let down = |stopped: &'static [NodeId]| move |id| !stopped.contains(&id);
        let five = [1, 2, 3, 4, 5];
        assert!(majority_without(&five, 5, down(&[4])));
        assert!(
            !majority_without(&five, 1, down(&[4, 5])),
            "남은 네 노드 가운데 둘만 돌면 과반이 아니다"
        );
        assert!(
            !majority_without(&[1], 1, down(&[])),
            "마지막 노드를 빼면 아무것도 남지 않는다"
        );
    }
}
