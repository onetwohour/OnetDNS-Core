//! Proposals from this node until they commit.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use super::sender::Dispatcher;
use super::threads::{lock, signal_progress};
use super::RaftHandle;
use crate::raft::{RaftNode, MAX_APPEND_BYTES, MAX_APPEND_ENTRIES, MAX_ENTRY_BYTES};

pub(super) const PROPOSAL_QUEUE: usize = 64;

/// Short enough not to add latency; proposals arriving within it share one fsync.
const PROPOSAL_BATCH_WINDOW: Duration = Duration::from_millis(2);

/// Term (8), index (8) and length (4).
const LOG_ENTRY_WIRE_OVERHEAD: usize = 8 + 8 + 4;

pub(super) const PROPOSAL_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct ProposalRequest {
    data: Vec<u8>,
    response: mpsc::Sender<Result<(u64, u64), String>>,
}

/// Counts a proposal in flight and releases it on every path, failures included.
struct PendingProposal {
    count: Arc<AtomicUsize>,
    progress: Arc<(Mutex<u64>, Condvar)>,
}

impl Drop for PendingProposal {
    /// The last one wakes the apply thread.
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            signal_progress(&self.progress);
        }
    }
}

/// Batches proposals that arrive within a short window into one log append: an fsync per proposal
/// would tie throughput to disk latency.
pub(super) fn run_proposal_worker(
    receiver: Receiver<ProposalRequest>,
    node: Arc<Mutex<RaftNode>>,
    dispatcher: Dispatcher,
    progress: Arc<(Mutex<u64>, Condvar)>,
    shutdown: Arc<AtomicBool>,
) {
    let mut carry = None;
    loop {
        let first = match carry.take() {
            Some(request) => request,
            None => match receiver.recv_timeout(Duration::from_millis(50)) {
                Ok(request) => request,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            },
        };
        let mut bytes = LOG_ENTRY_WIRE_OVERHEAD + first.data.len();
        let mut batch = vec![first];
        let batch_deadline = Instant::now() + PROPOSAL_BATCH_WINDOW;

        while batch.len() < MAX_APPEND_ENTRIES {
            let Some(remaining) = batch_deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            match receiver.recv_timeout(remaining) {
                Ok(request) => {
                    let request_bytes = LOG_ENTRY_WIRE_OVERHEAD + request.data.len();
                    if bytes + request_bytes > MAX_APPEND_BYTES {
                        carry = Some(request);
                        break;
                    }
                    bytes += request_bytes;
                    batch.push(request);
                }
                Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => {
                    break;
                }
            }
        }

        let data = batch
            .iter_mut()
            .map(|request| std::mem::take(&mut request.data))
            .collect();
        let result = {
            let mut node = lock(&node);
            node.propose_batch(data).map(|indexes| {
                let term = node.term();
                (indexes, term, node.force_replicate())
            })
        };
        match result {
            Ok((indexes, term, outputs)) => {
                dispatcher.dispatch(outputs);

                signal_progress(&progress);
                for (request, index) in batch.into_iter().zip(indexes) {
                    let _ = request.response.send(Ok((index, term)));
                }
            }
            Err(error) => {
                for request in batch {
                    let _ = request.response.send(Err(error.clone()));
                }
            }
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
        let rejected = |reason: &str| Err(ProposalError::Rejected(reason.to_string()));
        let undetermined = |reason: &str| Err(ProposalError::Undetermined(reason.to_string()));
        if data.is_empty() || data.len() > MAX_ENTRY_BYTES {
            return Err(ProposalError::Rejected(format!(
                "A Raft entry must be 1..={MAX_ENTRY_BYTES} bytes"
            )));
        }
        if self.shutdown.load(Ordering::Acquire)
            || !self.accepting_proposals.load(Ordering::Acquire)
        {
            return rejected("Cannot propose a change to a stopped Raft node");
        }
        let deadline = Instant::now() + PROPOSAL_TIMEOUT;
        self.pending_proposals.fetch_add(1, Ordering::AcqRel);
        let _pending = PendingProposal {
            count: self.pending_proposals.clone(),
            progress: self.progress.clone(),
        };
        if self.shutdown.load(Ordering::Acquire)
            || !self.accepting_proposals.load(Ordering::Acquire)
        {
            return rejected("Cannot propose a change to a stopped Raft node");
        }

        let (response, result) = mpsc::channel();
        match self
            .proposal_tx
            .try_send(ProposalRequest { data, response })
        {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                return rejected("The Raft proposal queue is full; try again shortly");
            }
            Err(TrySendError::Disconnected(_)) => {
                return rejected("The Raft proposal handler has stopped");
            }
        }
        // Once handed to the handler it may already be in the log, so any later failure is
        // undetermined.
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return undetermined("The Raft change request timed out");
        };
        let (index, proposal_term) = match result.recv_timeout(remaining) {
            Ok(Ok(appended)) => appended,
            Ok(Err(reason)) => return Err(ProposalError::Rejected(reason)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return undetermined("The Raft change request timed out");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return undetermined("The Raft proposal handler stopped before replying");
            }
        };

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
