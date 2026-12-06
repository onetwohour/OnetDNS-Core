//! Proposals from this node until they commit.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::threads::{lock, signal_progress};
use super::RaftHandle;

pub(super) const PROPOSAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Counts a proposal in flight and releases it on every path, failures included.
struct PendingProposal {
    count: Arc<AtomicUsize>,
    progress: Arc<(Mutex<u64>, Condvar)>,
}

impl Drop for PendingProposal {
    /// The last one wakes the apply thread.
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            signal_progress(&self.progress);
        }
    }
}

/// The caller decides from this what to do with state it changed alongside the proposal. An entry
/// in the log may still commit after the caller gave up waiting, so answering that it will not
/// apply would be false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalError {
    /// Never entered the log; will not apply.
    Rejected(String),
    /// Entered the log but was overwritten after a leader change; will not apply.
    Discarded,
    /// May be in the log, but the commit was not confirmed; if it commits later, every node applies
    /// it.
    Undetermined(String),
}

impl std::fmt::Display for ProposalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(reason) | Self::Undetermined(reason) => f.write_str(reason),
            Self::Discarded => f.write_str("The proposal was discarded because the leader changed"),
        }
    }
}

impl From<ProposalError> for String {
    fn from(error: ProposalError) -> Self {
        error.to_string()
    }
}

impl RaftHandle {
    /// Waits until the entry commits and returns its index. On failure the error says whether the
    /// entry might still apply.
    pub fn propose(&self, data: Vec<u8>) -> Result<u64, ProposalError> {
        let undetermined = |reason: &str| Err(ProposalError::Undetermined(reason.to_string()));
        let deadline = Instant::now() + PROPOSAL_TIMEOUT;
        // SeqCst, as in `shutdown`: either this sees the node closed or the node sees this pending.
        self.pending_proposals.fetch_add(1, Ordering::SeqCst);
        let _pending = PendingProposal {
            count: self.pending_proposals.clone(),
            progress: self.progress.clone(),
        };
        if !self.accepting_proposals.load(Ordering::SeqCst) {
            return Err(ProposalError::Rejected(
                "Cannot propose a change to a stopped Raft node".into(),
            ));
        }

        let (index, proposal_term, outputs) = {
            let mut node = lock(&self.node);
            let failed_before = node.fatal_error().is_some();
            match node.propose(data) {
                Ok(index) => (index, node.term(), node.force_replicate()),
                // The entry may have reached the disk before the write failed.
                Err(error) if !failed_before && node.fatal_error().is_some() => {
                    return Err(ProposalError::Undetermined(error));
                }
                Err(error) => return Err(ProposalError::Rejected(error)),
            }
        };
        self.dispatcher.dispatch(outputs);
        signal_progress(&self.progress);

        let (guard, condition) = &*self.progress;
        let mut generation = lock(guard);
        loop {
            {
                let node = lock(&self.node);
                if node.last_applied() >= index {
                    if node.entry_term(index) == proposal_term {
                        return Ok(index);
                    }
                    return Err(ProposalError::Discarded);
                }
                if let Some(error) = node.fatal_error() {
                    return undetermined(error);
                }
                if !node.is_leader() {
                    return undetermined("Lost leadership before the proposal was committed");
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return undetermined("The Raft change request was not agreed and applied in time");
            }
            let timeout = deadline.saturating_duration_since(now);
            let observed = *generation;
            let result = condition
                .wait_timeout_while(generation, timeout, |value| *value == observed)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            generation = result.0;
            if result.1.timed_out() {
                return undetermined("The Raft change request was not agreed and applied in time");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_pending_proposal_wakes_apply_progress() {
        let count = Arc::new(AtomicUsize::new(2));
        let progress = Arc::new((Mutex::new(0), Condvar::new()));
        let first = PendingProposal {
            count: count.clone(),
            progress: progress.clone(),
        };
        let last = PendingProposal {
            count: count.clone(),
            progress: progress.clone(),
        };

        drop(first);
        assert_eq!(count.load(Ordering::Acquire), 1);
        assert_eq!(*lock(&progress.0), 0, "아직 제안이 남으면 깨우지 않습니다");
        drop(last);
        assert_eq!(count.load(Ordering::Acquire), 0);
        assert_eq!(*lock(&progress.0), 1, "마지막 제안이 apply를 깨웁니다");
    }
}
