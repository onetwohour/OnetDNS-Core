//! Log replication: proposals, AppendEntries both ways, the commit index, and handing committed
//! entries to the state machine.

use super::{
    LogEntry, Msg, NodeId, Output, RaftNode, Role, ENTRY_HEADER_LEN, MAX_APPEND_BYTES,
    MAX_APPEND_ENTRIES, MAX_ENTRY_BYTES, MAX_LOG_ENTRIES,
};

impl RaftNode {
    /// Heartbeats when there is nothing to send.
    pub(super) fn broadcast_append(&self) -> Vec<Output> {
        self.peers
            .iter()
            .map(|peer| self.append_for(*peer))
            .collect()
    }

    /// Falls back to a snapshot when the follower needs compacted entries. Caps entries and bytes
    /// per message so catching up a lagging follower does not build a huge one.
    pub(super) fn append_for(&self, peer: NodeId) -> Output {
        let next = self.next_index.get(&peer).copied().unwrap_or(1);
        if self
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| next <= snapshot.index)
        {
            return self.snapshot_for(peer);
        }
        let prev_log_index = next.saturating_sub(1);
        let prev_log_term = self.term_at(prev_log_index);
        let mut bytes = 0;
        let entries = self
            .log_after(prev_log_index)
            .iter()
            .take(MAX_APPEND_ENTRIES)
            .take_while(|entry| {
                bytes += ENTRY_HEADER_LEN + entry.data.len();
                bytes <= MAX_APPEND_BYTES
            })
            .cloned()
            .collect();
        Output {
            to: peer,
            msg: Msg::AppendEntries {
                term: self.current_term,
                leader: self.id,
                prev_log_index,
                prev_log_term,
                entries,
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
        if data.is_empty() || data.len() > MAX_ENTRY_BYTES {
            return Err(format!("A Raft entry must be 1..={MAX_ENTRY_BYTES} bytes"));
        }
        if self.log.len() >= MAX_LOG_ENTRIES {
            return Err(
                "Raft log limit reached; a snapshot or operator compaction is needed".into(),
            );
        }
        let index = self
            .last_index()
            .checked_add(1)
            .ok_or("Raft log index overflowed")?;
        self.log.push(LogEntry {
            term: self.current_term,
            index,
            data,
        });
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
        if term != self.current_term
            || entries.len() > MAX_APPEND_ENTRIES
            || entries
                .iter()
                .any(|entry| entry.data.len() > MAX_ENTRY_BYTES)
            || entries.iter().map(|entry| entry.data.len()).sum::<usize>() > MAX_APPEND_BYTES
        {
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
        if !agrees
            || !entries
                .iter()
                .zip((1..).map(|step| prev_log_index.saturating_add(step)))
                .all(|(entry, index)| entry.index == index)
        {
            return vec![self.append_response(leader, false, self.last_index())];
        }

        let last_covered = base.max(prev_log_index.saturating_add(entries.len() as u64));
        let mut log_changed = false;
        for entry in entries.into_iter().filter(|entry| entry.index > base) {
            let offset = (entry.index - base - 1) as usize;
            match self.log.get(offset) {
                Some(held) if *held == entry => continue,
                Some(_) if entry.index <= self.commit_index => {
                    self.fail_stop(format!(
                        "Raft committed log rewrite attempt at index {}",
                        entry.index
                    ));
                    return Vec::new();
                }
                Some(_) => {
                    self.log.truncate(offset);
                    self.durable_log_len = self.durable_log_len.min(offset);
                }
                None => {}
            }
            self.log.push(entry);
            log_changed = true;
        }
        if self.log.len() > MAX_LOG_ENTRIES {
            self.fail_stop("Too many Raft log entries");
            return Vec::new();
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

    /// On success moves the follower's progress forward and recomputes the commit index.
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
        if success {
            let bounded = match_index
                .min(self.last_index())
                .max(self.match_index.get(&from).copied().unwrap_or(0));
            self.match_index.insert(from, bounded);
            self.next_index.insert(from, bounded.saturating_add(1));
            self.advance_commit();
            if bounded < self.last_index() {
                vec![self.append_for(from)]
            } else {
                Vec::new()
            }
        } else {
            let next = self.next_index.get(&from).copied().unwrap_or(1);

            let fallback = next.saturating_sub(1).max(1);
            let hinted = match_index.saturating_add(1).max(1);
            self.next_index.insert(from, fallback.min(hinted));
            vec![self.append_for(from)]
        }
    }

    /// Only an entry from the current term commits by count: counting replicas of an older term's
    /// entry can commit something a later leader overwrites.
    pub(super) fn advance_commit(&mut self) {
        let mut held: Vec<u64> = self
            .peers
            .iter()
            .map(|peer| self.match_index.get(peer).copied().unwrap_or(0))
            .collect();
        held.push(self.last_index());
        held.sort_unstable();
        // The last entry a majority holds. Terms never go down along the log, so when this one is
        // from an earlier term, so is every entry before it.
        let index = held[held.len() - self.quorum()];
        if index > self.commit_index && self.term_at(index) == self.current_term {
            self.commit_index = index;
        }
    }

    /// Committed entries that are not applied yet.
    pub fn next_committed(&self, limit: usize) -> Vec<LogEntry> {
        let committed = self.commit_index.saturating_sub(self.last_applied);
        self.log_after(self.last_applied)
            .iter()
            .take(usize::try_from(committed).unwrap_or(usize::MAX))
            .take(limit)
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
mod tests;
