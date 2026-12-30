//! Whose turn it is to build the filter, so one build runs at a time and the newest inputs win.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use onetdns_core::MutexExt;

#[derive(Default)]
struct BuildQueue {
    running: bool,
    /// Configuration changes waiting for the turn. They go before rebuilds, and a running rebuild
    /// stops for them.
    changes_waiting: usize,
    /// Rebuild requests so far. A build reflects every request made before it started.
    requests: u64,
    /// The requests the installed engine reflects.
    covered: u64,
}

/// Runs one filter build at a time, so a build that started earlier cannot replace a newer engine.
/// A rebuild stops at its next checkpoint once a newer request or a configuration change waits:
/// that build reads newer inputs, and its engine would replace this one anyway.
#[derive(Default)]
pub(crate) struct FilterBuilds {
    queue: Mutex<BuildQueue>,
    free: Condvar,
}

/// The right to build. Dropping it lets the next build run.
pub(crate) struct BuildTurn<'a> {
    builds: &'a FilterBuilds,
    /// The requests made before this build started.
    reflects: u64,
}

impl FilterBuilds {
    pub(super) fn request(&self) -> u64 {
        let mut queue = self.queue.lock_recover();
        queue.requests += 1;
        queue.requests
    }

    /// `None` once an installed engine reflects `request`.
    pub(super) fn rebuild_turn(&self, request: u64) -> Option<BuildTurn<'_>> {
        let queue = self.wait_while(|queue| queue.running || queue.changes_waiting > 0);
        (queue.covered < request).then(|| self.begin(queue))
    }

    /// For a configuration change, which goes ahead of waiting rebuilds and stops a running one.
    pub(crate) fn change_turn(&self) -> BuildTurn<'_> {
        self.queue.lock_recover().changes_waiting += 1;
        let mut queue = self.wait_while(|queue| queue.running);
        queue.changes_waiting -= 1;
        self.begin(queue)
    }

    /// For replacing a file that builds read. It waits for a running build instead of stopping it.
    pub(super) fn idle_turn(&self) -> BuildTurn<'_> {
        self.begin(self.wait_while(|queue| queue.running || queue.changes_waiting > 0))
    }

    fn wait_while(&self, busy: impl Fn(&BuildQueue) -> bool) -> MutexGuard<'_, BuildQueue> {
        self.free
            .wait_while(self.queue.lock_recover(), |queue| busy(queue))
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn begin(&self, mut queue: MutexGuard<'_, BuildQueue>) -> BuildTurn<'_> {
        queue.running = true;
        BuildTurn {
            builds: self,
            reflects: queue.requests,
        }
    }
}

impl BuildTurn<'_> {
    pub(super) fn superseded(&self) -> bool {
        let queue = self.builds.queue.lock_recover();
        queue.requests > self.reflects || queue.changes_waiting > 0
    }

    /// Records that the engine this turn built is the one running.
    pub(crate) fn installed(&self) {
        let mut queue = self.builds.queue.lock_recover();
        queue.covered = queue.covered.max(self.reflects);
    }
}

impl Drop for BuildTurn<'_> {
    fn drop(&mut self) {
        self.builds.queue.lock_recover().running = false;
        self.builds.free.notify_all();
    }
}

#[cfg(test)]
#[path = "../../tests/unit/filters/builds.rs"]
mod tests;
