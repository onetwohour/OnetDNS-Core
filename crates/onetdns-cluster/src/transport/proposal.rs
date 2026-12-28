//! Proposals from this node until they commit.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;

use super::threads::Progress;
use super::RaftHandle;

pub(super) const PROPOSAL_TIMEOUT: Duration = Duration::from_secs(5);

/// The callers waiting for their proposals. SeqCst on both fields: either a caller sees the node
/// closed, or the node that closed sees the caller waiting.
pub(super) struct Proposals {
    open: AtomicBool,
    pending: AtomicUsize,
}

impl Proposals {
    pub(super) fn new() -> Self {
        Self {
            open: AtomicBool::new(true),
            pending: AtomicUsize::new(0),
        }
    }

    /// `None` once closed.
    fn begin<'a>(&'a self, progress: &'a Progress) -> Option<PendingProposal<'a>> {
        self.pending.fetch_add(1, Ordering::SeqCst);
        let pending = PendingProposal {
            proposals: self,
            progress,
        };
        self.open.load(Ordering::SeqCst).then_some(pending)
    }

    pub(super) fn close(&self) {
        self.open.store(false, Ordering::SeqCst);
    }

    pub(super) fn pending(&self) -> usize {
        self.pending.load(Ordering::SeqCst)
    }
}

/// Counts a proposal in flight and releases it on every path, failures included.
struct PendingProposal<'a> {
    proposals: &'a Proposals,
    progress: &'a Progress,
}

impl Drop for PendingProposal<'_> {
    /// The last one wakes the apply thread.
    fn drop(&mut self) {
        if self.proposals.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.progress.signal();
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
    /// The caller's check refused it, so it never entered the log; will not apply.
    Refused(String),
    /// Entered the log but was overwritten after a leader change; will not apply.
    Discarded,
    /// May be in the log, but the commit was not confirmed; if it commits later, every node applies
    /// it.
    Undetermined(String),
}

impl std::fmt::Display for ProposalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(reason) | Self::Refused(reason) | Self::Undetermined(reason) => {
                f.write_str(reason)
            }
            Self::Discarded => f.write_str("The proposal was discarded because the leader changed"),
        }
    }
}

impl From<ProposalError> for String {
    fn from(error: ProposalError) -> Self {
        error.to_string()
    }
}

const STOPPED: &str = "Cannot propose a change to a stopped Raft node";

impl RaftHandle {
    /// Waits until the entry commits and returns its index. `check` judges the entry against the
    /// state machine with every earlier entry applied, and the entry goes in right after them; if
    /// another goes in first, `check` runs again. Every node applies a committed entry, so one the
    /// state machine cannot take would stop them all. On failure the error says whether the entry
    /// might still apply.
    pub fn propose(
        &self,
        data: Vec<u8>,
        check: impl Fn(&[u8]) -> Result<(), String>,
    ) -> Result<u64, ProposalError> {
        let shared = &*self.shared;
        let undetermined = |reason: &str| Err(ProposalError::Undetermined(reason.to_string()));
        let Some(_pending) = shared.proposals.begin(&shared.progress) else {
            return Err(ProposalError::Rejected(STOPPED.into()));
        };

        let settle_by = Instant::now() + PROPOSAL_TIMEOUT;
        let (index, term) = loop {
            let end = self.settled(settle_by)?;
            check(&data).map_err(ProposalError::Refused)?;
            let mut node = shared.node.lock_recover();
            if (node.last_index(), node.term()) != end {
                continue;
            }
            // A stop sets the flag under this lock, so a check that outlasted the shutdown drain
            // adds nothing to the log of a stopped node.
            if shared.stopped() {
                return Err(ProposalError::Rejected(STOPPED.into()));
            }
            let failed_before = node.fatal_error().is_some();
            match node.propose(data) {
                Ok(index) => {
                    shared.send(node.force_replicate());
                    break (index, node.term());
                }
                // The entry may have reached the disk before the write failed.
                Err(error) if !failed_before && node.fatal_error().is_some() => {
                    return Err(ProposalError::Undetermined(error));
                }
                Err(error) => return Err(ProposalError::Rejected(error)),
            }
        };
        shared.progress.signal();

        let deadline = Instant::now() + PROPOSAL_TIMEOUT;
        loop {
            let seen = shared.progress.count();
            {
                let node = shared.node.lock_recover();
                if node.last_applied() >= index {
                    return outcome(index, term, node.entry_term(index));
                }
                if let Some(error) = node.fatal_error() {
                    return undetermined(error);
                }
                if !node.is_leader() {
                    return undetermined("Lost leadership before the proposal was committed");
                }
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return undetermined("The Raft change request was not agreed and applied in time");
            };
            shared.progress.wait_past_within(seen, left);
        }
    }

    /// Where the log ends, as index and term, once this leader has applied all of it.
    fn settled(&self, deadline: Instant) -> Result<(u64, u64), ProposalError> {
        let shared = &*self.shared;
        loop {
            let seen = shared.progress.count();
            if shared.stopped() {
                return Err(ProposalError::Rejected(STOPPED.into()));
            }
            {
                let node = shared.node.lock_recover();
                if !node.is_leader() {
                    let reason = node.fatal_error().unwrap_or("This node is not the leader");
                    return Err(ProposalError::Rejected(reason.to_string()));
                }
                if node.last_applied() >= node.last_index() {
                    return Ok((node.last_index(), node.term()));
                }
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return Err(ProposalError::Rejected(
                    "Earlier Raft changes were not applied in time".into(),
                ));
            };
            shared.progress.wait_past_within(seen, left);
        }
    }
}

/// What became of the entry proposed at `index` in `term`, once the entry applied at that index
/// has `applied_term`: 0 when a snapshot replaced it, and then which entry applied is unknown.
fn outcome(index: u64, term: u64, applied_term: u64) -> Result<u64, ProposalError> {
    match applied_term {
        0 => Err(ProposalError::Undetermined(
            "A snapshot replaced the Raft log before the proposal was seen applied".into(),
        )),
        applied if applied == term => Ok(index),
        _ => Err(ProposalError::Discarded),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// A snapshot past the entry keeps no term for it, so which entry applied is unknown.
    fn an_entry_a_snapshot_replaced_is_undetermined() {
        assert_eq!(outcome(5, 2, 2), Ok(5));
        assert_eq!(outcome(5, 2, 3), Err(ProposalError::Discarded));
        assert!(matches!(
            outcome(5, 2, 0),
            Err(ProposalError::Undetermined(_))
        ));
    }

    #[test]
    fn last_pending_proposal_wakes_apply_progress() {
        let proposals = Proposals::new();
        let progress = Progress::default();
        let first = proposals.begin(&progress).unwrap();
        let last = proposals.begin(&progress).unwrap();

        drop(first);
        assert_eq!(proposals.pending(), 1);
        assert_eq!(progress.count(), 0, "아직 제안이 남으면 깨우지 않습니다");
        drop(last);
        assert_eq!(proposals.pending(), 0);
        assert_eq!(progress.count(), 1, "마지막 제안이 apply를 깨웁니다");

        proposals.close();
        assert!(proposals.begin(&progress).is_none());
        assert_eq!(proposals.pending(), 0);
    }
}
