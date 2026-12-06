//! Applies committed entries to the state machine, and takes and installs its snapshots.

use onetdns_core::MutexExt;

use super::{Shared, StateMachine};
use crate::raft::MAX_APPEND_ENTRIES;

pub(super) fn run(shared: &Shared, machine: &mut impl StateMachine) {
    loop {
        let seen = shared.progress.count();
        loop {
            match advance(shared, machine) {
                Ok(true) => shared.progress.signal(),
                Ok(false) => break,
                Err(reason) => {
                    shared.node.lock_recover().fail_stop(reason);
                    shared.progress.signal();
                }
            }
        }
        if shared.stopped() {
            return;
        }
        shared.progress.wait_past(seen);
    }
}

/// Takes one step, or returns false when there is none to take. The node is unlocked while the
/// state machine works, so a slow one does not hold up heartbeats.
fn advance(shared: &Shared, machine: &mut impl StateMachine) -> Result<bool, String> {
    let pending = {
        let node = shared.node.lock_recover();
        if node.fatal_error().is_some() {
            return Ok(false);
        }
        node.pending_snapshot()
    };
    if let Some(snapshot) = pending {
        machine.install(&snapshot.data).map_err(|error| {
            format!(
                "Could not install Raft snapshot {} into the state machine: {error}",
                snapshot.index
            )
        })?;
        let response = shared
            .node
            .lock_recover()
            .finish_snapshot_install(snapshot)?;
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
    let entries = shared
        .node
        .lock_recover()
        .next_committed_batch(MAX_APPEND_ENTRIES);
    let (Some(first), Some(last)) = (entries.first(), entries.last()) else {
        return Ok(false);
    };
    for entry in entries.iter().filter(|entry| !entry.data.is_empty()) {
        machine
            .apply(&entry.data)
            .map_err(|error| format!("Could not apply Raft log entry {}: {error}", entry.index))?;
    }
    shared
        .node
        .lock_recover()
        .mark_applied_batch(first.index, last.index)?;
    Ok(true)
}
