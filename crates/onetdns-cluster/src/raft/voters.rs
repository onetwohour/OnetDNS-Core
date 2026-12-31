//! One node joins or leaves at a time, so any two majorities share a node.

use sha2::{Digest, Sha256};

use super::{Kind, LogEntry, NodeId, RaftNode, Role, Snapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoterChange {
    Add(NodeId),
    Remove(NodeId),
}

impl RaftNode {
    pub(super) fn voters_data(&self) -> &[u8] {
        let logged = self.log.voters().map(|entry| entry.data.as_slice());
        logged
            .or_else(|| self.snapshot.as_ref().map(Snapshot::voters_data))
            .unwrap_or(&self.listed)
    }

    pub fn voters(&self) -> impl ExactSizeIterator<Item = NodeId> + '_ {
        ids(self.voters_data())
    }

    pub(super) fn is_voter(&self, id: NodeId) -> bool {
        self.voters().any(|voter| voter == id)
    }

    pub(super) fn quorum(&self) -> usize {
        self.voters().len() / 2 + 1
    }

    /// The first leader needs every node, or new nodes could start a second cluster beside theirs.
    pub(super) fn votes_to_win(&self) -> usize {
        if self.last_index() == 0 {
            self.voters().len()
        } else {
            self.quorum()
        }
    }

    pub fn change_voters(
        &mut self,
        change: VoterChange,
        hears: impl Fn(NodeId) -> bool,
    ) -> Result<u64, String> {
        self.check_leads()?;
        let listing = self.log.voters().map_or(0, |entry| entry.index);
        if listing > self.commit_index {
            return Err("The cluster has not agreed on who votes yet; try again shortly".into());
        }
        let up = |id| id == self.id || hears(id);
        let mut voters: Vec<_> = self.voters().collect();
        match change {
            VoterChange::Add(id) => {
                let Err(at) = voters.binary_search(&id) else {
                    return Err(format!("Already a voting cluster node: {id}"));
                };
                self.check_joins(id, up)?;
                voters.insert(at, id);
            }
            VoterChange::Remove(id) => {
                let Ok(at) = voters.binary_search(&id) else {
                    return Err(format!("Not a voting cluster node: {id}"));
                };
                voters.remove(at);
            }
        }
        if !has_majority(voters.iter().copied(), up) {
            return Err("Too few of the nodes that would vote are running".into());
        }
        let index = self
            .last_index()
            .checked_add(1)
            .ok_or("Raft log index overflowed")?;
        self.append(vec![LogEntry {
            term: self.current_term,
            index,
            kind: Kind::Voters,
            data: encoded(voters),
        }])
    }

    fn check_joins(&self, id: NodeId, up: impl Fn(NodeId) -> bool) -> Result<(), String> {
        let peer = self
            .peer(id)
            .ok_or_else(|| format!("Not listed in cluster_raft_peers: {id}"))?;
        if peer.matched < self.commit_index {
            return Err(format!(
                "The node has not caught up with the leader yet: {id}"
            ));
        }
        let mut running = self.peers.iter().filter(|peer| up(peer.id));
        match running.find(|peer| peer.listed != Some(self.listed_digest)) {
            None => Ok(()),
            Some(peer) => Err(format!(
                "cluster_raft_peers may list different nodes here and on node {}",
                peer.id
            )),
        }
    }

    pub(super) fn leave_if_removed(&mut self) {
        let listing = self.log.voters().map_or(0, |entry| entry.index);
        if self.role == Role::Leader && listing <= self.last_applied && !self.is_voter(self.id) {
            onetdns_core::info!(
                event = "raft.left",
                node = self.id,
                term = self.current_term,
                "Removed from the voting nodes; stepping down as Raft leader"
            );
            self.role = Role::Follower;
            self.leader_id = None;
            self.reset_election_timeout();
        }
    }

    pub fn matched(&self, peer: NodeId) -> Option<u64> {
        self.peer(peer)
            .filter(|_| self.is_leader())
            .map(|peer| peer.matched)
    }

    pub fn lists_the_same(&self, peer: NodeId) -> Option<bool> {
        let listed = self.peer(peer).filter(|_| self.is_leader())?.listed?;
        Some(listed == self.listed_digest)
    }
}

pub(super) fn listing(id: NodeId, peers: &[NodeId]) -> Vec<u8> {
    let mut ids = [peers, &[id]].concat();
    ids.sort_unstable();
    encoded(ids)
}

pub(super) fn digest(listed: &[u8]) -> u64 {
    let digest = Sha256::digest(listed);
    u64::from_be_bytes(*digest.first_chunk().expect("a digest has 32 bytes"))
}

fn encoded(ids: Vec<NodeId>) -> Vec<u8> {
    ids.into_iter().flat_map(NodeId::to_be_bytes).collect()
}

fn ids(data: &[u8]) -> impl ExactSizeIterator<Item = NodeId> + '_ {
    let (ids, _) = data.as_chunks();
    ids.iter().map(|id| NodeId::from_be_bytes(*id))
}

pub(super) fn well_formed(data: &[u8]) -> bool {
    data.len() % size_of::<NodeId>() == 0
        && ids(data).next().is_some_and(|first| first != 0)
        && ids(data).is_sorted_by(|before, after| before < after)
}

pub(crate) fn has_majority(
    voters: impl Iterator<Item = NodeId> + Clone,
    up: impl Fn(NodeId) -> bool,
) -> bool {
    let running = voters.clone().filter(|&id| up(id)).count();
    running > voters.count() / 2
}

#[cfg(test)]
#[path = "../../tests/unit/raft/voters.rs"]
mod tests;
