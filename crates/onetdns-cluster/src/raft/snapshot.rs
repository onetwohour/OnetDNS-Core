use super::log::{held, latest_voters};
use super::{
    changes, voters, Change, LogEntry, Msg, NodeId, Output, Peer, RaftNode, Role, Snapshot,
};

#[derive(Debug, Clone)]
pub(super) struct IncomingSnapshot {
    pub(super) leader: NodeId,
    pub(super) leader_term: u64,
    index: u64,
    term: u64,
    data: Vec<u8>,
    complete: bool,
}

impl Snapshot {
    pub(super) const LENGTH: usize = size_of::<u32>();

    pub(super) fn new(index: u64, term: u64, state: Vec<u8>, voters: &[u8]) -> Self {
        let mut data = state;
        data.reserve_exact(voters.len() + Self::LENGTH);
        data.extend_from_slice(voters);
        data.extend_from_slice(&(voters.len() as u32).to_be_bytes());
        Self { index, term, data }
    }

    pub(super) fn read(index: u64, term: u64, data: Vec<u8>) -> Option<Self> {
        let (_, voters) = Self::split(&data)?;
        voters::well_formed(voters).then_some(Self { index, term, data })
    }

    fn split(data: &[u8]) -> Option<(&[u8], &[u8])> {
        let (rest, length) = data.split_last_chunk()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        rest.split_at_checked(rest.len().checked_sub(length)?)
    }

    pub fn state(&self) -> &[u8] {
        Self::split(&self.data).map_or(&[], |(state, _)| state)
    }

    pub(super) fn voters_data(&self) -> &[u8] {
        Self::split(&self.data).map_or(&[], |(_, voters)| voters)
    }
}

impl RaftNode {
    pub fn snapshot_due(&self) -> bool {
        let message = self.cfg.part_bytes.min(self.cfg.capacity);
        let due = self.snapshot_bytes().max(message);
        self.log.bytes() > due && held(self.applied_entries()) > due
    }

    fn applied_entries(&self) -> &[LogEntry] {
        let count = self.last_applied.saturating_sub(self.snapshot_index());
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        &self.log[..count.min(self.log.len())]
    }

    pub fn applied_changes(&self) -> impl Iterator<Item = Change<'_>> {
        changes(self.applied_entries()).filter(|change| !change.data.is_empty())
    }

    pub fn compact(&mut self, state: Vec<u8>) -> Result<(), String> {
        let previous = self.snapshot_index();
        let included_index = self.last_applied;
        if included_index <= previous || included_index > self.commit_index {
            return Err("Raft snapshot index is outside the applied range".into());
        }
        let included_term = self.term_at(included_index);
        if included_term == 0 {
            return Err("Could not find the term at the Raft snapshot index".into());
        }
        let remove = usize::try_from(included_index - previous)
            .map_err(|_| "Could not compute the Raft snapshot log range")?;
        if remove > self.log.len() {
            return Err("Raft snapshot log range is outside the retained log".into());
        }
        let voters = match (latest_voters(&self.log[..remove]), &self.snapshot) {
            (Some(at), _) => &self.log[at].data,
            (None, Some(snapshot)) => snapshot.voters_data(),
            (None, None) => &self.listed,
        };
        let snapshot = Snapshot::new(included_index, included_term, state, voters);
        self.log.drop_covered(remove);
        self.snapshot = Some(snapshot);
        for peer in &mut self.peers {
            peer.snapshot_offset = 0;
        }
        self.rewrite_state = true;
        self.persist()
    }

    pub(super) fn snapshot_for(&self, peer: &Peer, snapshot: &Snapshot) -> Output {
        let rest = usize::try_from(peer.snapshot_offset)
            .ok()
            .and_then(|offset| snapshot.data.get(offset..));
        let (offset, rest) = match rest {
            Some(rest) => (peer.snapshot_offset, rest),
            None => (0, snapshot.data.as_slice()),
        };
        let chunk = &rest[..rest.len().min(self.cfg.part_bytes)];
        Output {
            to: peer.id,
            msg: Msg::InstallSnapshot {
                term: self.current_term,
                leader: self.id,
                last_included_index: snapshot.index,
                last_included_term: snapshot.term,
                offset,
                data: chunk.to_vec(),
                done: chunk.len() == rest.len(),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// Only at the expected offset, or mixed chunks could inject a chosen state.
    pub(super) fn handle_install_snapshot(
        &mut self,
        term: u64,
        leader: NodeId,
        last_included_index: u64,
        last_included_term: u64,
        offset: u64,
        data: Vec<u8>,
        done: bool,
    ) -> Vec<Output> {
        if term != self.current_term || last_included_index == 0 || last_included_term == 0 {
            return vec![self.snapshot_response(leader, last_included_index, 0, false)];
        }
        self.role = Role::Follower;
        self.leader_id = Some(leader);
        self.pre_votes = None;
        self.reset_election_timeout();

        if last_included_index <= self.last_applied {
            self.incoming_snapshot = None;
            return vec![self.snapshot_response(leader, last_included_index, 0, true)];
        }

        let same = self.incoming_snapshot.as_ref().is_some_and(|incoming| {
            incoming.leader == leader
                && incoming.leader_term == term
                && incoming.index == last_included_index
                && incoming.term == last_included_term
        });
        if !same {
            if offset != 0 {
                self.incoming_snapshot = None;
                return vec![self.snapshot_response(leader, last_included_index, 0, false)];
            }
            self.incoming_snapshot = Some(IncomingSnapshot {
                leader,
                leader_term: term,
                index: last_included_index,
                term: last_included_term,
                data: Vec::new(),
                complete: false,
            });
        }

        let capacity = self.cfg.capacity;
        let incoming = self
            .incoming_snapshot
            .as_mut()
            .expect("The same snapshot receive state was created");
        let expected = incoming.data.len() as u64;
        if offset < expected {
            let Ok(start) = usize::try_from(offset) else {
                self.incoming_snapshot = None;
                return vec![self.snapshot_response(leader, last_included_index, 0, false)];
            };
            let end = start.saturating_add(data.len());
            if incoming.data.get(start..end) != Some(data.as_slice()) {
                self.incoming_snapshot = None;
                return vec![self.snapshot_response(leader, last_included_index, 0, false)];
            }
            return vec![self.snapshot_response(leader, last_included_index, expected, false)];
        }
        if offset != expected || (data.is_empty() && !(done && offset > 0)) {
            return vec![self.snapshot_response(leader, last_included_index, expected, false)];
        }
        if incoming.data.len() + data.len() > capacity {
            self.fail_stop(format!(
                "The state of the cluster takes more than the {capacity} bytes this node has memory for"
            ));
            return Vec::new();
        }
        incoming.data.extend_from_slice(&data);
        incoming.complete = done;
        let received = incoming.data.len() as u64;
        if !done {
            return vec![self.snapshot_response(leader, last_included_index, received, false)];
        }
        let voters = Snapshot::split(&incoming.data).map(|(_, voters)| voters);
        if !voters.is_some_and(voters::well_formed) {
            self.fail_stop("The Raft leader sent a malformed snapshot");
        }
        Vec::new()
    }

    fn snapshot_response(
        &self,
        leader: NodeId,
        last_included_index: u64,
        next_offset: u64,
        installed: bool,
    ) -> Output {
        Output {
            to: leader,
            msg: Msg::InstallSnapshotResp {
                term: self.current_term,
                last_included_index,
                next_offset,
                installed,
            },
        }
    }

    pub fn pending_snapshot(&self) -> Option<Snapshot> {
        self.incoming_snapshot
            .as_ref()
            .filter(|incoming| incoming.complete && incoming.index > self.last_applied)
            .and_then(|incoming| {
                Snapshot::read(incoming.index, incoming.term, incoming.data.clone())
            })
    }

    /// Only now: moved earlier, a crash would leave the snapshot unapplied.
    pub fn finish_snapshot_install(
        &mut self,
        snapshot: Snapshot,
    ) -> Result<Option<Output>, String> {
        let (index, term) = (snapshot.index, snapshot.term);
        if index <= self.last_applied {
            return Err("Raft snapshot index is behind the applied range".into());
        }
        let covered = if self.term_at(index) == term {
            usize::try_from(index - self.snapshot_index())
                .map_err(|_| "Could not compute the Raft snapshot suffix range")?
                .min(self.log.len())
        } else {
            self.log.len()
        };
        self.log.drop_covered(covered);
        self.snapshot = Some(snapshot);
        self.commit_index = self.commit_index.max(index);
        self.last_applied = index;
        self.rewrite_state = true;
        self.persist()?;
        let incoming = self
            .incoming_snapshot
            .take_if(|incoming| incoming.index == index && incoming.term == term);
        Ok(incoming.map(|incoming| self.snapshot_response(incoming.leader, index, 0, true)))
    }

    pub(super) fn handle_install_snapshot_resp(
        &mut self,
        from: NodeId,
        term: u64,
        last_included_index: u64,
        next_offset: u64,
        installed: bool,
    ) -> Vec<Output> {
        if self.role != Role::Leader || term != self.current_term {
            return Vec::new();
        }
        let (covered, last) = (self.snapshot_index(), self.last_index());
        let Some(peer) = self.peer_mut(from) else {
            return Vec::new();
        };
        peer.heard = true;
        if last_included_index != covered {
            return Vec::new();
        }
        let due = if installed {
            peer.snapshot_offset = 0;
            peer.matched = last_included_index.max(peer.matched);
            peer.next = peer.matched.saturating_add(1);
            peer.matched < last
        } else {
            peer.snapshot_offset = next_offset;
            true
        };
        let peer = *peer;
        if installed {
            self.advance_commit();
        }
        due.then(|| self.append_for(&peer)).into_iter().collect()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/raft/snapshot.rs"]
mod tests;
