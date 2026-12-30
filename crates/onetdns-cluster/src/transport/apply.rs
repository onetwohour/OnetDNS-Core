//! Applies committed entries to the state machine, and takes and installs its snapshots.

use onetdns_core::MutexExt;

use super::{ApplyError, Shared, StateMachine};

pub(super) fn run(shared: &Shared, machine: &mut impl StateMachine) {
    loop {
        let seen = shared.progress.count();
        loop {
            match advance(shared, machine) {
                Ok(true) => shared.progress.signal(),
                Ok(false) => break,
                Err(ApplyError::Stopping) => {
                    shared.halt();
                    return;
                }
                Err(ApplyError::Failed(reason)) => {
                    shared.node.lock_recover().fail_stop(reason);
                    shared.progress.signal();
                }
            }
        }
        if shared.stopped.is_raised() {
            return;
        }
        shared.progress.wait_past(seen);
    }
}

/// Takes one step, or returns false when there is none to take. The node is unlocked while the
/// state machine works, so a slow one does not hold up heartbeats.
fn advance(shared: &Shared, machine: &mut impl StateMachine) -> Result<bool, ApplyError> {
    let pending = {
        let node = shared.node.lock_recover();
        if node.fatal_error().is_some() {
            return Ok(false);
        }
        node.pending_snapshot()
    };
    if let Some(snapshot) = pending {
        machine.install(&snapshot.data).map_err(|error| {
            error.context(format_args!(
                "Could not install Raft snapshot {} into the state machine",
                snapshot.index
            ))
        })?;
        let mut node = shared.node.lock_recover();
        let response = node.finish_snapshot_install(snapshot)?;
        shared.send(response.into_iter().collect());
        return Ok(true);
    }
    if shared.proposals.pending() == 0 && shared.node.lock_recover().snapshot_due() {
        let snapshot = machine
            .snapshot()
            .map_err(|error| format!("Could not create a Raft state machine snapshot: {error}"))?;
        shared.node.lock_recover().compact(snapshot)?;
        return Ok(true);
    }
    let entries = shared.node.lock_recover().next_committed();
    let (Some(first), Some(last)) = (entries.first(), entries.last()) else {
        return Ok(false);
    };
    for entry in entries.iter().filter(|entry| !entry.data.is_empty()) {
        machine.apply(&entry.data).map_err(|error| {
            error.context(format_args!(
                "Could not apply Raft log entry {}",
                entry.index
            ))
        })?;
    }
    shared
        .node
        .lock_recover()
        .mark_applied(first.index, last.index)?;
    Ok(true)
}

impl ApplyError {
    /// Puts what failed before the reason.
    fn context(self, what: std::fmt::Arguments) -> Self {
        match self {
            Self::Failed(reason) => Self::Failed(format!("{what}: {reason}")),
            Self::Stopping => Self::Stopping,
        }
    }
}
