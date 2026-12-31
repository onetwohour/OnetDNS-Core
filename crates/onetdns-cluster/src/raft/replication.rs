use super::log::held;
use super::{
    changes, follows, Change, Kind, LogEntry, Msg, NodeId, Output, Peer, RaftNode, Role, LOG_COPIES,
};

impl RaftNode {
    pub(super) fn broadcast_append(&self) -> Vec<Output> {
        self.peers
            .iter()
            .map(|peer| self.append_for(peer))
            .collect()
    }

    pub(super) fn append_for(&self, peer: &Peer) -> Output {
        if let Some(snapshot) = &self.snapshot {
            if peer.next <= snapshot.index {
                return self.snapshot_for(peer, snapshot);
            }
        }
        let prev_log_index = peer.next - 1;
        let prev_log_term = self.term_at(prev_log_index);
        Output {
            to: peer.id,
            msg: Msg::AppendEntries {
                term: self.current_term,
                leader: self.id,
                prev_log_index,
                prev_log_term,
                entries: self.batch_after(prev_log_index).cloned().collect(),
                leader_commit: self.commit_index,
            },
        }
    }

    pub fn force_replicate(&mut self) -> Vec<Output> {
        if self.is_leader() {
            self.heartbeat_elapsed = 0;
            self.broadcast_append()
        } else {
            Vec::new()
        }
    }

    pub(super) fn check_leads(&self) -> Result<(), String> {
        if self.is_leader() {
            return Ok(());
        }
        Err(self
            .fatal
            .clone()
            .unwrap_or_else(|| "This node is not the leader".to_string()))
    }

    pub fn propose(&mut self, change: &[u8]) -> Result<u64, String> {
        self.check_leads()?;
        let count = change.len().div_ceil(self.cfg.part_bytes);
        if count == 0 {
            return Err("A Raft change cannot be empty".into());
        }
        let last = self
            .last_index()
            .checked_add(count as u64)
            .ok_or("Raft log index overflowed")?;
        let parts: Vec<_> = change
            .chunks(self.cfg.part_bytes)
            .zip(self.last_index() + 1..)
            .map(|(part, index)| LogEntry {
                term: self.current_term,
                index,
                kind: if index < last { Kind::Part } else { Kind::End },
                data: part.to_vec(),
            })
            .collect();
        self.check_size("The change", held(&parts))?;
        self.append(parts)
    }

    pub(super) fn append(&mut self, entries: Vec<LogEntry>) -> Result<u64, String> {
        if !self.log_has_room(&entries) {
            return Err("The Raft log is full; earlier changes are not applied yet".into());
        }
        for entry in entries {
            self.log.push(entry);
        }
        self.advance_commit();
        self.persist()?;
        Ok(self.last_index())
    }

    pub(super) fn log_has_room(&self, entries: &[LogEntry]) -> bool {
        let voters = entries.iter().all(|entry| entry.kind == Kind::Voters);
        let reserved = if voters { self.cfg.part_bytes } else { 0 };
        self.log.bytes() + held(entries) <= LOG_COPIES * self.capacity() + reserved
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_append(
        &mut self,
        term: u64,
        leader: NodeId,
        prev_log_index: u64,
        prev_log_term: u64,
        entries: Vec<LogEntry>,
        leader_commit: u64,
    ) -> Vec<Output> {
        if term != self.current_term {
            return vec![self.append_response(leader, false, self.last_index())];
        }
        if self.leader_id != Some(leader) {
            onetdns_core::info!(
                event = "raft.leader_observed",
                node = self.id,
                leader = leader,
                term = self.current_term,
                "Confirmed Raft leader"
            );
        }
        if self
            .incoming_snapshot
            .as_ref()
            .is_some_and(|incoming| incoming.leader != leader || incoming.leader_term != term)
        {
            self.incoming_snapshot = None;
        }
        self.role = Role::Follower;
        self.leader_id = Some(leader);
        self.pre_votes = None;
        self.reset_election_timeout();

        // What the snapshot covers is committed, so the leader holds the same entries.
        let base = self.snapshot_index();
        let agrees = prev_log_index < base
            || (prev_log_index <= self.last_index()
                && self.term_at(prev_log_index) == prev_log_term);
        if !agrees || !follows(prev_log_index, &entries) {
            return vec![self.append_response(leader, false, self.last_index())];
        }

        let mut last_covered = base.max(prev_log_index);
        let mut log_changed = false;
        for entry in entries.into_iter().filter(|entry| entry.index > base) {
            let index = entry.index;
            let offset = (index - base - 1) as usize;
            if self.log.get(offset).is_some_and(|held| *held != entry) {
                if index <= self.commit_index {
                    self.fail_stop(format!(
                        "Raft committed log rewrite attempt at index {index}"
                    ));
                    return Vec::new();
                }
                self.log.truncate(offset);
                log_changed = true;
            }
            if offset == self.log.len() {
                if !self.log_has_room(std::slice::from_ref(&entry)) {
                    break;
                }
                self.log.push(entry);
                log_changed = true;
            }
            last_covered = index;
        }
        // Entries past the covered ones may still conflict with the leader's.
        self.commit_index = self.commit_index.max(leader_commit.min(last_covered));
        if log_changed && self.persist().is_err() {
            return Vec::new();
        }
        vec![self.append_response(leader, true, last_covered)]
    }

    fn append_response(&self, leader: NodeId, success: bool, match_index: u64) -> Output {
        Output {
            to: leader,
            msg: Msg::AppendEntriesResp {
                term: self.current_term,
                success,
                match_index,
                capacity: self.capacity() as u64,
                listed: self.listed_digest,
            },
        }
    }

    /// Fewer entries than it acknowledged means it lost its log, so its progress starts over.
    pub(super) fn handle_append_resp(
        &mut self,
        from: NodeId,
        term: u64,
        success: bool,
        match_index: u64,
        capacity: u64,
        listed: u64,
    ) -> Vec<Output> {
        if self.role != Role::Leader || term != self.current_term {
            return Vec::new();
        }
        let last = self.last_index();
        let Some(peer) = self.peer_mut(from) else {
            return Vec::new();
        };
        peer.heard = true;
        peer.capacity = Some(capacity);
        peer.listed = Some(listed);
        let due = if success {
            let known = peer.matched;
            peer.matched = match_index.min(last).max(known);
            peer.next = peer.matched.saturating_add(1);
            peer.matched > known && peer.matched < last
        } else {
            if match_index < peer.matched {
                peer.matched = 0;
            }
            peer.next = match_index.saturating_add(1).min(peer.next - 1).max(1);
            true
        };
        let peer = *peer;
        if success {
            self.advance_commit();
        }
        due.then(|| self.append_for(&peer)).into_iter().collect()
    }

    /// An older term's entry on a majority can still be overwritten by a later leader.
    pub(super) fn advance_commit(&mut self) {
        let last = self.last_index();
        let holds = |id| match self.peer(id) {
            Some(peer) => peer.matched,
            None if id == self.id => last,
            None => 0,
        };
        let mut held: Vec<u64> = self.voters().map(holds).collect();
        held.sort_unstable();
        // Terms never go down along the log.
        let index = held[held.len() - self.quorum()];
        if index > self.commit_index && self.term_at(index) == self.current_term {
            self.commit_index = index;
        }
    }

    /// Changes that end by the commit index, until they fill one message.
    pub fn next_committed(&self) -> Vec<Change<'static>> {
        let entries = self.log_after(self.last_applied);
        let committed = (self.commit_index - self.last_applied) as usize;
        let mut room = Some(self.cfg.part_bytes);
        changes(&entries[..committed.min(entries.len())])
            .take_while(|change| {
                let taken = room.is_some();
                room = room.and_then(|room| room.checked_sub(change.data.len()));
                taken
            })
            .map(|change| Change {
                index: change.index,
                data: change.data.into_owned().into(),
            })
            .collect()
    }

    pub fn mark_applied(&mut self, index: u64) -> Result<(), String> {
        if index <= self.last_applied || index > self.commit_index {
            return Err("Raft applied index went backwards".into());
        }
        self.last_applied = index;
        self.leave_if_removed();
        self.persist()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/raft/replication.rs"]
mod tests;
