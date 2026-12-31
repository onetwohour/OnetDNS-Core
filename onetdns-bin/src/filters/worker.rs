use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_core::signal::{self, Signal};
use onetdns_core::{MutexExt, Uptime};

pub(super) struct Pace {
    /// How long a rebuild waits for more changes, so a burst costs one build.
    pub(super) settle: Duration,
    /// A schedule boundary takes effect up to this late.
    pub(super) check: Duration,
}

pub(super) const PACE: Pace = Pace {
    settle: Duration::from_millis(250),
    check: Duration::from_secs(20),
};

/// In build times, so a filter that keeps failing takes a hundredth of one core.
const RETRY_AFTER: u32 = 100;

#[derive(Default)]
struct WorkerState {
    queued: Arc<Signal>,
    running: bool,
    failure: Option<Failure>,
}

struct Failure {
    error: String,
    failed_ms: u64,
    retry_at: Uptime,
}

#[derive(Default)]
pub(crate) struct DeferredRebuild(Mutex<WorkerState>);

impl DeferredRebuild {
    pub(crate) fn request(&self) {
        self.0.lock_recover().queued.raise();
    }

    pub(crate) fn status_json(&self) -> String {
        let state = self.0.lock_recover();
        let pending = state.running || state.queued.is_raised();
        let failure = state.failure.as_ref().map_or_else(
            || "\"error\":null".to_string(),
            |failure| {
                let error = onetdns_core::json::escape(&failure.error);
                format!("\"error\":{error},\"failed_ms\":{}", failure.failed_ms)
            },
        );
        format!("{{\"pending\":{pending},{failure}}}")
    }

    pub(super) fn clear_failure(&self) {
        self.0.lock_recover().failure = None;
    }

    /// Drops a request still waiting at the end: the next generation builds from the config.
    pub(super) fn run(
        &self,
        rebuild: &dyn Fn() -> Result<(usize, usize), String>,
        stale: &dyn Fn() -> bool,
        shutdown: &Signal,
        pace: &Pace,
    ) {
        loop {
            let queued = self.0.lock_recover().queued.clone();
            let signalled = signal::sleep(pace.check, &[shutdown, &queued]);
            if signalled && shutdown.sleep(pace.settle) {
                return;
            }
            if signalled || self.due(stale) {
                self.build(rebuild);
            }
        }
    }

    fn due(&self, stale: &dyn Fn() -> bool) -> bool {
        match &self.0.lock_recover().failure {
            Some(failure) => Uptime::now() >= failure.retry_at,
            None => stale(),
        }
    }

    fn build(&self, rebuild: &dyn Fn() -> Result<(usize, usize), String>) {
        {
            let mut state = self.0.lock_recover();
            state.running = true;
            state.queued = Arc::default();
        }
        let started = Uptime::now();
        // A panic must not leave `running` set, or the dashboard waits forever.
        let result = catch_unwind(AssertUnwindSafe(rebuild))
            .unwrap_or_else(|_| Err("The filter build stopped unexpectedly".to_string()));
        let mut state = self.0.lock_recover();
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
