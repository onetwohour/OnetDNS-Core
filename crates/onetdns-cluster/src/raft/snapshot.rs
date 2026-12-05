//! Log compaction: taking a snapshot, sending it in chunks, and installing one.

use super::{
    LogEntry, Msg, NodeId, Output, RaftNode, Role, Snapshot, MAX_SNAPSHOT_BYTES,
    SNAPSHOT_CHUNK_BYTES, SNAPSHOT_LOG_THRESHOLD,
};

/// A snapshot arriving in chunks. Remembers the leader and term so chunks from different
/// snapshots never mix when the leader changes.
#[derive(Debug, Clone)]
pub(super) struct IncomingSnapshot {
    pub(super) leader: NodeId,
    pub(super) leader_term: u64,
    index: u64,
    term: u64,
    data: Vec<u8>,
    complete: bool,
}

impl RaftNode {
    /// Whether entries applied since the snapshot passed the threshold.
    pub fn snapshot_due(&self) -> bool {
        let base = self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
        self.last_applied.saturating_sub(base) >= SNAPSHOT_LOG_THRESHOLD
    }

    /// Entries applied since the snapshot; the caller builds the next snapshot from them.
    pub fn applied_entries_after_snapshot(&self) -> Vec<LogEntry> {
        let base = self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
        let count = usize::try_from(self.last_applied.saturating_sub(base))
            .unwrap_or(usize::MAX)
            .min(self.log.len());
        self.log[..count].to_vec()
    }

    /// Compacts the log into `data`, the caller's snapshot of the applied state. The snapshot point
    /// must be applied already: compacting past it would drop entries that were never applied.
    pub fn compact(&mut self, data: Vec<u8>) -> Result<(), String> {
        if data.is_empty() || data.len() > MAX_SNAPSHOT_BYTES {
            return Err(format!(
                "Raft snapshot size must be 1..={MAX_SNAPSHOT_BYTES} bytes"
            ));
        }
        let previous = self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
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
        self.log.drain(..remove);
        self.snapshot = Some(Snapshot {
            index: included_index,
            term: included_term,
            data,
        });
        self.snapshot_offsets.clear();
        self.durable_log_len = 0;
        self.snapshot_dirty = true;
        if !self.persist() {
            return Err(self
                .fatal
                .clone()
                .unwrap_or_else(|| "Could not save the Raft snapshot to disk".into()));
        }
        Ok(())
    }

    /// Tracks progress per node.
    pub(super) fn snapshot_for(&self, peer: NodeId) -> Output {
        let snapshot = self
            .snapshot
            .as_ref()
            .expect("A snapshot exists for replication before the snapshot index");
        let requested = self.snapshot_offsets.get(&peer).copied().unwrap_or(0);
        let offset = usize::try_from(requested)
            .ok()
            .filter(|offset| *offset <= snapshot.data.len())
            .unwrap_or(0);
        let end = offset
            .saturating_add(SNAPSHOT_CHUNK_BYTES)
            .min(snapshot.data.len());
        Output {
            to: peer,
            msg: Msg::InstallSnapshot {
                term: self.current_term,
                leader: self.id,
                last_included_index: snapshot.index,
                last_included_term: snapshot.term,
                offset: offset as u64,
                data: snapshot.data[offset..end].to_vec(),
                done: end == snapshot.data.len(),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    /// Refuses a chunk at any offset but the expected one, and checks the total size: writing at
    /// any offset would let mixed chunks inject a chosen state.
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
        if term != self.current_term
            || last_included_index == 0
            || last_included_term == 0
            || data.len() > SNAPSHOT_CHUNK_BYTES
        {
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
        if offset != expected
            || (data.is_empty() && !(done && offset > 0))
            || incoming.data.len().saturating_add(data.len()) > MAX_SNAPSHOT_BYTES
        {
            return vec![self.snapshot_response(leader, last_included_index, expected, false)];
        }
        incoming.data.extend_from_slice(&data);
        incoming.complete = done;
        let received = incoming.data.len() as u64;
        if done {
            Vec::new()
        } else {
            vec![self.snapshot_response(leader, last_included_index, received, false)]
        }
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

    /// Fully received but not yet applied; the caller applies it and then reports back.
    pub fn pending_snapshot(&self) -> Option<Snapshot> {
        self.incoming_snapshot
            .as_ref()
            .filter(|incoming| {
                incoming.complete
                    && incoming.leader_term == self.current_term
                    && self.leader_id == Some(incoming.leader)
            })
            .map(|incoming| Snapshot {
                index: incoming.index,
                term: incoming.term,
                data: incoming.data.clone(),
            })
    }

    /// Discards the log up to the snapshot and moves the applied index only now: moving them before
    /// the caller applies the snapshot would leave it unapplied after a crash.
    pub fn finish_snapshot_install(&mut self, index: u64) -> Result<Output, String> {
        let incoming = self
            .incoming_snapshot
            .as_ref()
            .filter(|incoming| {
                incoming.complete
                    && incoming.index == index
                    && incoming.leader_term == self.current_term
                    && self.leader_id == Some(incoming.leader)
            })
            .cloned()
            .ok_or_else(|| "No completed Raft snapshot receive state".to_string())?;

        let retain_suffix = self.term_at(incoming.index) == incoming.term;
        let old_base = self.snapshot.as_ref().map_or(0, |snapshot| snapshot.index);
        if retain_suffix {
            let remove = usize::try_from(incoming.index.saturating_sub(old_base))
                .map_err(|_| "Could not compute the Raft snapshot suffix range")?;
            if remove <= self.log.len() {
                self.log.drain(..remove);
            } else {
                self.log.clear();
            }
        } else {
            self.log.clear();
        }
        self.snapshot = Some(Snapshot {
            index: incoming.index,
            term: incoming.term,
            data: incoming.data,
        });
        self.commit_index = self.commit_index.max(incoming.index);
        self.last_applied = incoming.index;
        self.durable_log_len = 0;
        self.snapshot_dirty = true;
        if !self.persist() {
            return Err(self
                .fatal
                .clone()
                .unwrap_or_else(|| "Could not save the Raft snapshot install state".into()));
        }
        self.incoming_snapshot = None;
        Ok(self.snapshot_response(incoming.leader, incoming.index, 0, true))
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
        let Some(snapshot) = self.snapshot.as_ref() else {
            return Vec::new();
        };
        if snapshot.index != last_included_index {
            return Vec::new();
        }
        if installed {
            self.snapshot_offsets.remove(&from);
            let bounded = last_included_index
                .min(self.last_index())
                .max(self.match_index.get(&from).copied().unwrap_or(0));
            self.match_index.insert(from, bounded);
            self.next_index.insert(from, bounded.saturating_add(1));
            self.advance_commit();
            return (bounded < self.last_index())
                .then(|| self.append_for(from))
                .into_iter()
                .collect();
        }

        let offset = usize::try_from(next_offset)
            .ok()
            .filter(|offset| *offset <= snapshot.data.len())
            .unwrap_or(0);
        self.snapshot_offsets.insert(from, offset as u64);
        vec![self.snapshot_for(from)]
    }
}

#[cfg(test)]
mod tests;
