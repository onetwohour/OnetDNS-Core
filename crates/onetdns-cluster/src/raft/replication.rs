//! Log replication: proposals, AppendEntries both ways, the commit index, and handing committed
//! entries to the state machine.

use super::{
    LogEntry, Msg, NodeId, Output, RaftNode, Role, MAX_APPEND_BYTES, MAX_APPEND_ENTRIES,
    MAX_ENTRY_BYTES, MAX_LOG_ENTRIES,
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
        let mut entries = Vec::new();
        let mut bytes = 0usize;
        for entry in self.log.iter().filter(|entry| entry.index >= next) {
            let encoded = 8usize
                .saturating_add(8)
                .saturating_add(4)
                .saturating_add(entry.data.len());
            if !entries.is_empty()
                && (entries.len() >= MAX_APPEND_ENTRIES
                    || bytes.saturating_add(encoded) > MAX_APPEND_BYTES)
            {
                break;
            }
            if encoded > MAX_APPEND_BYTES {
                break;
            }
            bytes = bytes.saturating_add(encoded);
            entries.push(entry.clone());
        }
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
        Ok(self.propose_batch(vec![data])?[0])
    }

    /// Persists once for the whole batch: an fsync per entry ties throughput to disk latency.
    /// Rejects the whole batch if any entry is over the limit, so a caller never has to guess how
    /// much went in.
    pub fn propose_batch(&mut self, entries: Vec<Vec<u8>>) -> Result<Vec<u64>, String> {
        if !self.is_leader() {
            return Err(self
                .fatal
                .clone()
                .unwrap_or_else(|| "This node is not the leader".to_string()));
        }
        if entries.is_empty() || entries.len() > MAX_APPEND_ENTRIES {
            return Err(format!(
                "A Raft proposal batch must have 1..={MAX_APPEND_ENTRIES} entries"
            ));
        }
        if entries
            .iter()
            .any(|data| data.is_empty() || data.len() > MAX_ENTRY_BYTES)
        {
            return Err(format!("A Raft entry must be 1..={MAX_ENTRY_BYTES} bytes"));
        }
        let encoded_bytes = entries.iter().fold(0usize, |total, data| {
            total
                .saturating_add(8)
                .saturating_add(8)
                .saturating_add(4)
                .saturating_add(data.len())
        });
        if encoded_bytes > MAX_APPEND_BYTES {
            return Err(format!(
                "The encoded size of a Raft proposal batch must be at most {MAX_APPEND_BYTES} bytes"
            ));
        }
        if self.log.len().saturating_add(entries.len()) > MAX_LOG_ENTRIES {
            return Err(
                "Raft log limit reached; a snapshot or operator compaction is needed".into(),
            );
        }
        let first_index = self
            .last_index()
            .checked_add(1)
            .ok_or_else(|| "Raft log index overflowed".to_string())?;
        let last_offset = u64::try_from(entries.len() - 1)
            .map_err(|_| "Raft proposal batch size overflowed".to_string())?;
        first_index
            .checked_add(last_offset)
            .ok_or_else(|| "Raft log index overflowed".to_string())?;

        let mut indexes = Vec::with_capacity(entries.len());
        for (offset, data) in entries.into_iter().enumerate() {
            let index = first_index + offset as u64;
            indexes.push(index);
            self.log.push(LogEntry {
                term: self.current_term,
                index,
                data,
            });
        }
        self.advance_commit();
        if !self.persist() {
            return Err(self
                .fatal
                .clone()
                .unwrap_or_else(|| "Could not save Raft state to disk".into()));
        }
        Ok(indexes)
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
        if term < self.current_term {
            return vec![self.append_response(leader, false, self.last_index())];
        }
        if term != self.current_term || entries.len() > MAX_APPEND_ENTRIES {
            return vec![self.append_response(leader, false, self.last_index())];
        }
        if entries
            .iter()
            .any(|entry| entry.data.len() > MAX_ENTRY_BYTES)
            || entries.iter().fold(0usize, |total, entry| {
                total.saturating_add(entry.data.len())
            }) > MAX_APPEND_BYTES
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

        if prev_log_index > self.last_index() || self.term_at(prev_log_index) != prev_log_term {
            return vec![self.append_response(leader, false, self.last_index())];
        }
        let mut expected = prev_log_index.saturating_add(1);
        for entry in &entries {
            if entry.index != expected {
                return vec![self.append_response(leader, false, self.last_index())];
            }
            expected = expected.saturating_add(1);
        }

        let mut log_changed = false;
        let base = self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
        for entry in entries.iter().cloned() {
            let Some(relative) = entry.index.checked_sub(base.saturating_add(1)) else {
                return vec![self.append_response(leader, false, self.last_index())];
            };
            let Ok(offset) = usize::try_from(relative) else {
                return vec![self.append_response(leader, false, self.last_index())];
            };
            if offset < self.log.len() {
                if self.log[offset].term != entry.term || self.log[offset].data != entry.data {
                    if entry.index <= self.commit_index {
                        self.fail_stop(format!(
                            "Raft committed log rewrite attempt at index {}",
                            entry.index
                        ));
                        return Vec::new();
                    }
                    self.log.truncate(offset);

                    self.durable_log_len = self.durable_log_len.min(offset);
                    self.log.push(entry);
                    log_changed = true;
                }
            } else if offset == self.log.len() {
                self.log.push(entry);
                log_changed = true;
            } else {
                return vec![self.append_response(leader, false, self.last_index())];
            }
        }
        if self.log.len() > MAX_LOG_ENTRIES {
            self.fail_stop("Too many Raft log entries");
            return Vec::new();
        }
        if leader_commit > self.commit_index {
            self.commit_index = leader_commit.min(self.last_index());
        }

        if log_changed && !self.persist() {
            return Vec::new();
        }
        let last_new = entries.last().map_or(prev_log_index, |entry| entry.index);
        vec![self.append_response(leader, true, last_new)]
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
        for index in (self.commit_index.saturating_add(1)..=self.last_index()).rev() {
            if self.term_at(index) != self.current_term {
                continue;
            }
            let replicated = 1 + self
                .peers
                .iter()
                .filter(|peer| self.match_index.get(peer).copied().unwrap_or(0) >= index)
                .count();
            if replicated >= self.quorum() {
                self.commit_index = index;
                break;
            }
        }
    }

    pub fn next_committed(&self) -> Option<LogEntry> {
        if self.last_applied >= self.commit_index {
            return None;
        }
        let index = self.last_applied.checked_add(1)?;
        let base = self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
        usize::try_from(index.checked_sub(base)?.checked_sub(1)?)
            .ok()
            .and_then(|offset| self.log.get(offset))
            .cloned()
    }

    pub fn next_committed_batch(&self, limit: usize) -> Vec<LogEntry> {
        if limit == 0 || self.last_applied >= self.commit_index {
            return Vec::new();
        }
        let base = self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
        let Ok(start) = usize::try_from(self.last_applied.saturating_sub(base)) else {
            return Vec::new();
        };
        let committed = self.commit_index - self.last_applied;
        let count = usize::try_from(committed).unwrap_or(usize::MAX).min(limit);
        self.log
            .get(start..start.saturating_add(count))
            .unwrap_or_default()
            .to_vec()
    }

    pub fn mark_applied(&mut self, index: u64) -> Result<(), String> {
        self.mark_applied_batch(index, index)
    }

    /// Persists once for the range.
    pub fn mark_applied_batch(&mut self, first: u64, last: u64) -> Result<(), String> {
        if first != self.last_applied.saturating_add(1) || last < first || last > self.commit_index
        {
            return Err("Raft applied index went backwards".into());
        }
        self.last_applied = last;
        if !self.persist() {
            return Err(self
                .fatal
                .clone()
                .unwrap_or_else(|| "Could not save Raft state to disk".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
