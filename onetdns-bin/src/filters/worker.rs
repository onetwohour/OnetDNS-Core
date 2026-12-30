//! Rebuilds the filter outside a request: after a change that was answered before it took effect,
//! when the service blocking schedule turns, and again after a build that failed.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use onetdns_core::{MutexExt, Uptime};

use crate::threads::{raise, sleep_or};

pub(super) struct Pace {
    /// How long a requested rebuild waits for more changes, so a burst costs one build.
    pub(super) settle: Duration,
    /// How often an idle worker looks for a reason to build: a schedule boundary takes effect up to
    /// this late.
    pub(super) check: Duration,
}

pub(super) const PACE: Pace = Pace {
    settle: Duration::from_millis(250),
    check: Duration::from_secs(20),
};

/// A failed build runs again after this many times its own duration, so a filter that keeps
/// failing takes about a hundredth of one core.
const RETRY_AFTER: u32 = 100;

#[derive(Default)]
struct WorkerState {
    running: bool,
    /// The running filter stays as it was.
    failure: Option<Failure>,
}

struct Failure {
    error: String,
    /// Tells this failure from an earlier one with the same error.
    failed_ms: u64,
    retry_at: Uptime,
}

/// Requests made while a build runs merge into one later build, which reads the newest inputs.
#[derive(Default)]
pub(crate) struct DeferredRebuild {
    /// A signal for `threads::raise`. A build clears it under `state` as it starts, so the status
    /// never reads idle in between.
    queued: AtomicBool,
    state: Mutex<WorkerState>,
}

impl DeferredRebuild {
    pub(crate) fn request(&self) {
        raise(&self.queued);
    }

    pub(crate) fn status_json(&self) -> String {
        let state = self.state.lock_recover();
        let pending = state.running || self.queued.load(Ordering::Acquire);
        let failure = state.failure.as_ref().map_or_else(
            || "\"error\":null".to_string(),
            |failure| {
                let error = onetdns_core::json::escape(&failure.error);
                format!("\"error\":{error},\"failed_ms\":{}", failure.failed_ms)
            },
        );
        format!("{{\"pending\":{pending},{failure}}}")
    }

    /// For an engine installed by any build: what failed before no longer matters.
    pub(super) fn clear_failure(&self) {
        self.state.lock_recover().failure = None;
    }

    /// Runs until `shutdown`. `stale` says whether the running filter no longer fits the schedule.
    /// A request still waiting at the end is dropped: the next generation builds its filter from
    /// the config.
    pub(super) fn run(
        &self,
        rebuild: &dyn Fn() -> Result<(usize, usize), String>,
        stale: &dyn Fn() -> bool,
        shutdown: &AtomicBool,
        pace: &Pace,
    ) {
        loop {
            let signalled = sleep_or(pace.check, &[shutdown, &self.queued]);
            if signalled && sleep_or(pace.settle, &[shutdown]) {
                return;
            }
            if signalled || self.due(stale) {
                self.build(rebuild);
            }
        }
    }

    fn due(&self, stale: &dyn Fn() -> bool) -> bool {
        match &self.state.lock_recover().failure {
            Some(failure) => Uptime::now() >= failure.retry_at,
            None => stale(),
        }
    }

    fn build(&self, rebuild: &dyn Fn() -> Result<(usize, usize), String>) {
        {
            let mut state = self.state.lock_recover();
            state.running = true;
            self.queued.store(false, Ordering::Relaxed);
        }
        let started = Uptime::now();
        // A panic must not leave `running` set, or the dashboard waits forever.
        let result = catch_unwind(AssertUnwindSafe(rebuild))
            .unwrap_or_else(|_| Err("The filter build stopped unexpectedly".to_string()));
        let mut state = self.state.lock_recover();
        state.running = false;
        let previous = state.failure.take();
        if let Err(error) = result {
            if previous.is_none_or(|previous| previous.error != error) {
                onetdns_core::warn!(
                    event = "filter.deferred_rebuild_failed",
                    %error,
                    "Could not apply filter changes; keeping the previous filter"
                );
            }
            state.failure = Some(Failure {
                error,
                failed_ms: onetdns_core::unix_now_ms(),
                retry_at: Uptime::now() + started.elapsed() * RETRY_AFTER,
            });
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/filters/worker.rs"]
mod tests;
