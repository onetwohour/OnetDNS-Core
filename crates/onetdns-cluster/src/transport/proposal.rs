use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use onetdns_core::tcp::SUSPECT_AFTER;
use onetdns_core::MutexExt;

use super::threads::Progress;
use super::RaftHandle;
use crate::raft::{RaftNode, VoterChange};

pub(super) const PROPOSAL_TIMEOUT: Duration = SUSPECT_AFTER;

/// SeqCst on both: a caller sees the node closed, or the node sees the caller.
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

struct PendingProposal<'a> {
    proposals: &'a Proposals,
    progress: &'a Progress,
}

impl Drop for PendingProposal<'_> {
    fn drop(&mut self) {
        if self.proposals.pending.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.progress.signal();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalError {
    Rejected(String),
    Refused(String),
    Discarded,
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

struct Patience {
    until: Instant,
    committed: u64,
}

impl Patience {
    fn new(committed: u64, now: Instant) -> Self {
        Self {
            until: now + PROPOSAL_TIMEOUT,
            committed,
        }
    }

    fn left(&mut self, committed: u64, now: Instant) -> Option<Duration> {
        if committed > self.committed {
            *self = Self::new(committed, now);
        }
        self.until.checked_duration_since(now)
    }
}

impl RaftHandle {
    /// `check` says how large a snapshot is after the change.
    pub fn propose(
        &self,
        change: &[u8],
        check: impl Fn(&[u8]) -> Result<usize, String>,
    ) -> Result<u64, ProposalError> {
        let shared = &*self.shared;
        let Some(_pending) = shared.proposals.begin(&shared.progress) else {
            return Err(ProposalError::Rejected(STOPPED.into()));
        };

        let mut patience = Patience::new(0, Instant::now());
        let (index, term) = loop {
            let end = self.settled(&mut patience)?;
            let bytes = check(change).map_err(ProposalError::Refused)?;
            let mut node = shared.node.lock_recover();
            if (node.last_index(), node.term()) != end {
                continue;
            }
            node.check_state(bytes).map_err(ProposalError::Refused)?;
            break self.enter(&mut node, |node| node.propose(change))?;
        };
        self.applied(index, term)
    }

    pub fn change_voters(&self, change: VoterChange) -> Result<u64, ProposalError> {
        let shared = &*self.shared;
        let Some(_pending) = shared.proposals.begin(&shared.progress) else {
            return Err(ProposalError::Rejected(STOPPED.into()));
        };
        let mut node = shared.node.lock_recover();
        let entered = self.enter(&mut node, |node| {
            node.change_voters(change, |id| shared.hears(id))
        });
        drop(node);
        let (index, term) = entered?;
        self.applied(index, term)
    }

    fn enter(
        &self,
        node: &mut RaftNode,
        append: impl FnOnce(&mut RaftNode) -> Result<u64, String>,
    ) -> Result<(u64, u64), ProposalError> {
        let shared = &*self.shared;
        // The stop is set under this lock, so nothing enters the log of a stopped node.
        if shared.stopped.is_raised() {
            return Err(ProposalError::Rejected(STOPPED.into()));
        }
        let failed_before = node.fatal_error().is_some();
        match append(node) {
            Ok(index) => {
                shared.send(node.force_replicate());
                Ok((index, node.term()))
            }
            // The entry may have reached the disk before the write failed.
            Err(error) if !failed_before && node.fatal_error().is_some() => {
                Err(ProposalError::Undetermined(error))
            }
            Err(error) => Err(ProposalError::Rejected(error)),
        }
    }

    fn applied(&self, index: u64, term: u64) -> Result<u64, ProposalError> {
        let shared = &*self.shared;
        let undetermined = |reason: &str| Err(ProposalError::Undetermined(reason.to_string()));
        shared.progress.signal();

        let mut patience = Patience::new(0, Instant::now());
        loop {
            let seen = shared.progress.count();
            let committed = {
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
                node.commit_index()
            };
            if shared.stopped.is_raised() {
                return undetermined("The Raft node stopped before the change was applied");
            }
            let Some(left) = patience.left(committed, Instant::now()) else {
                return undetermined("The Raft change request was not agreed and applied in time");
            };
            shared.progress.wait_past_within(seen, left);
        }
    }

    fn settled(&self, patience: &mut Patience) -> Result<(u64, u64), ProposalError> {
        let shared = &*self.shared;
        loop {
            let seen = shared.progress.count();
            if shared.stopped.is_raised() {
                return Err(ProposalError::Rejected(STOPPED.into()));
            }
            let committed = {
                let node = shared.node.lock_recover();
                if !node.is_leader() {
                    let reason = node.fatal_error().unwrap_or("This node is not the leader");
                    return Err(ProposalError::Rejected(reason.to_string()));
                }
                if node.last_applied() >= node.last_index() {
                    return Ok((node.last_index(), node.term()));
                }
                node.commit_index()
            };
            let Some(left) = patience.left(committed, Instant::now()) else {
                return Err(ProposalError::Rejected(
                    "Earlier Raft changes were not applied in time".into(),
                ));
            };
            shared.progress.wait_past_within(seen, left);
        }
    }
}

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
#[path = "../../tests/unit/transport/proposal.rs"]
mod tests;
