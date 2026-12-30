//! Log replication: proposals, AppendEntries both ways, the commit index, and handing committed
//! entries to the state machine.

use super::{follows, LogEntry, Msg, NodeId, Output, Peer, RaftNode, Role};

impl RaftNode {
    /// Heartbeats when there is nothing to send.
    pub(super) fn broadcast_append(&self) -> Vec<Output> {
        self.peers
            .iter()
            .map(|peer| self.append_for(peer))
            .collect()
    }

    /// Falls back to a snapshot when the follower needs compacted entries.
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

    /// Replicates now instead of waiting for the next heartbeat.
    pub fn force_replicate(&mut self) -> Vec<Output> {
        if self.is_leader() {
            self.heartbeat_elapsed = 0;
            self.broadcast_append()
        } else {
            Vec::new()
        }
    }

    /// Leader only. Returns the assigned index.
    pub fn propose(&mut self, data: Vec<u8>) -> Result<u64, String> {
        if !self.is_leader() {
            return Err(self
                .fatal
                .clone()
                .unwrap_or_else(|| "This node is not the leader".to_string()));
        }
        let max = self.cfg.max_entry_bytes;
        if data.is_empty() || data.len() > max {
            return Err(format!("A Raft entry must be 1..={max} bytes"));
        }
        let index = self
            .last_index()
            .checked_add(1)
            .ok_or("Raft log index overflowed")?;
        let entry = LogEntry {
            term: self.current_term,
            index,
            data,
        };
        if !self.log_has_room(&entry) {
            return Err("The Raft log is full; earlier changes are not applied yet".into());
        }
        self.log.push(entry);
        self.advance_commit();
        self.persist()?;
        Ok(index)
    }

    #[allow(clippy::too_many_arguments)]
    /// Accepts only when the previous index and term match this log; otherwise the leader steps
    /// back to find where they agree. Conflicting entries after that point are cut; only
    /// uncommitted entries can conflict.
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
        if !agrees || !follows(prev_log_index, &entries, self.cfg.max_entry_bytes) {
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
                // The leader keeps offering what does not fit yet.
                if !self.log_has_room(&entry) {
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
            },
        }
    }

    /// On success moves the follower's progress forward and recomputes the commit index. A follower
    /// that took nothing new waits for the next heartbeat. One that refuses with fewer entries than
    /// it acknowledged lost its log with its state file, and its progress starts over.
    pub(super) fn handle_append_resp(
        &mut self,
        from: NodeId,
        term: u64,
        success: bool,
        match_index: u64,
    ) -> Vec<Output> {
        if self.role != Role::Leader || term != self.current_term {
            return Vec::new();
        }
        let last = self.last_index();
        let Some(peer) = self.peer_mut(from) else {
            return Vec::new();
        };
        peer.heard = true;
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

    /// Only an entry from the current term commits by count: counting replicas of an older term's
    /// entry can commit something a later leader overwrites.
    pub(super) fn advance_commit(&mut self) {
        let mut held: Vec<u64> = self.peers.iter().map(|peer| peer.matched).collect();
        held.push(self.last_index());
        held.sort_unstable();
        // The last entry a majority holds. Terms never go down along the log, so when this one is
        // from an earlier term, so is every entry before it.
        let index = held[held.len() - self.quorum()];
        if index > self.commit_index && self.term_at(index) == self.current_term {
            self.commit_index = index;
        }
    }

    /// Committed entries that are not applied yet, as many as one message takes.
    pub fn next_committed(&self) -> Vec<LogEntry> {
        self.batch_after(self.last_applied)
            .take_while(|entry| entry.index <= self.commit_index)
            .cloned()
            .collect()
    }

    /// Persists once for the range.
    pub fn mark_applied(&mut self, first: u64, last: u64) -> Result<(), String> {
        if first != self.last_applied.saturating_add(1) || last < first || last > self.commit_index
        {
            return Err("Raft applied index went backwards".into());
        }
        self.last_applied = last;
        self.persist()
    }
}

#[cfg(test)]
#[path = "../../tests/unit/raft/replication.rs"]
mod tests;
