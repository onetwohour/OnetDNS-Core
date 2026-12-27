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
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    /// Builds only when asked to.
    const ON_REQUEST: Pace = Pace {
        settle: Duration::ZERO,
        check: Duration::from_secs(3600),
    };
    const EAGER: Pace = Pace {
        settle: Duration::ZERO,
        check: Duration::from_millis(5),
    };

    /// The worker on its own thread. A failing test leaves it behind rather than waiting on it.
    struct Worker {
        shutdown: Arc<AtomicBool>,
        thread: std::thread::JoinHandle<()>,
    }

    impl Worker {
        fn spawn(
            deferred: &Arc<DeferredRebuild>,
            pace: Pace,
            rebuild: impl Fn() -> Result<(usize, usize), String> + Send + 'static,
        ) -> Self {
            Self::following(deferred, pace, || false, rebuild)
        }

        /// Returns once the worker sleeps, so what wakes it is what the test does next.
        fn following(
            deferred: &Arc<DeferredRebuild>,
            pace: Pace,
            stale: impl Fn() -> bool + Send + 'static,
            rebuild: impl Fn() -> Result<(usize, usize), String> + Send + 'static,
        ) -> Self {
            let shutdown = Arc::new(AtomicBool::new(false));
            let thread = {
                let (deferred, shutdown) = (deferred.clone(), shutdown.clone());
                std::thread::spawn(move || deferred.run(&rebuild, &stale, &shutdown, &pace))
            };
            std::thread::sleep(Duration::from_millis(100));
            Self { shutdown, thread }
        }

        /// Stops the worker once `done` holds.
        fn stop_when(self, done: impl Fn() -> bool) {
            crate::testing::wait_until("작업자가 요청을 처리하지 못했습니다", done);
            self.stop();
        }

        /// How long the worker takes to end once stopped.
        fn stop(self) -> Duration {
            let stopping = std::time::Instant::now();
            crate::threads::raise(&self.shutdown);
            crate::testing::wait_until(
                "멈추라는 신호가 작업자를 깨우지 않았습니다",
                || self.thread.is_finished(),
            );
            let stopped = stopping.elapsed();
            self.thread.join().unwrap();
            stopped
        }
    }

    /// A build that counts itself and ends with `result`.
    fn counted(
        builds: &Arc<AtomicUsize>,
        result: Result<(usize, usize), String>,
    ) -> impl Fn() -> Result<(usize, usize), String> + Send + 'static {
        let builds = builds.clone();
        move || {
            builds.fetch_add(1, Ordering::SeqCst);
            result.clone()
        }
    }

    fn pending(deferred: &DeferredRebuild) -> bool {
        deferred.status_json().contains("\"pending\":true")
    }

    #[test]
    fn requests_made_during_a_build_merge_into_one_later_build() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let rebuild = {
            let (deferred, builds) = (deferred.clone(), builds.clone());
            move || {
                if builds.fetch_add(1, Ordering::SeqCst) == 0 {
                    for _ in 0..5 {
                        deferred.request();
                    }
                }
                Ok((0, 0))
            }
        };
        deferred.request();
        Worker::spawn(&deferred, ON_REQUEST, rebuild)
            .stop_when(|| builds.load(Ordering::SeqCst) >= 2 && !pending(&deferred));
        assert_eq!(builds.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_failed_build_is_reported_and_the_next_success_clears_it() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let requested_ms = onetdns_core::unix_now_ms();
        deferred.request();
        let failing = counted(&builds, Err("bad \"rule\"".to_string()));
        Worker::spawn(&deferred, ON_REQUEST, failing)
            .stop_when(|| builds.load(Ordering::SeqCst) == 1 && !pending(&deferred));
        let status = onetdns_core::json::parse(&deferred.status_json()).unwrap();
        let error = status.get("error").and_then(|error| error.as_str());
        assert_eq!(error, Some("bad \"rule\""));
        let failed_ms = status.get("failed_ms").and_then(|ms| ms.as_u64()).unwrap();
        assert!((requested_ms..=onetdns_core::unix_now_ms()).contains(&failed_ms));

        deferred.request();
        Worker::spawn(&deferred, ON_REQUEST, counted(&builds, Ok((0, 0))))
            .stop_when(|| builds.load(Ordering::SeqCst) == 2 && !pending(&deferred));
        assert_eq!(deferred.status_json(), "{\"pending\":false,\"error\":null}");
    }

    #[test]
    fn a_failed_build_runs_again_without_a_request() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let rebuild = {
            let builds = builds.clone();
            move || match builds.fetch_add(1, Ordering::SeqCst) {
                0 => Err("the list could not be read".to_string()),
                _ => Ok((0, 0)),
            }
        };
        let worker = Worker::spawn(&deferred, EAGER, rebuild);
        assert_eq!(
            builds.load(Ordering::SeqCst),
            0,
            "대조군이 무효입니다: 요청도 오류도 없이 빌드했습니다"
        );
        deferred.request();
        worker.stop_when(|| deferred.status_json() == "{\"pending\":false,\"error\":null}");
        assert_eq!(
            builds.load(Ordering::SeqCst),
            2,
            "실패한 빌드는 요청 없이 다시 돌고, 성공하면 멈춰야 합니다"
        );
    }

    #[test]
    fn a_filter_behind_the_schedule_is_built_once() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let behind = Arc::new(AtomicBool::new(true));
        let rebuild = {
            let (builds, behind) = (builds.clone(), behind.clone());
            move || {
                builds.fetch_add(1, Ordering::SeqCst);
                behind.store(false, Ordering::SeqCst);
                Ok((0, 0))
            }
        };
        let stale = {
            let behind = behind.clone();
            move || behind.load(Ordering::SeqCst)
        };
        let worker = Worker::following(&deferred, EAGER, stale, rebuild);
        std::thread::sleep(Duration::from_millis(50));
        worker.stop();
        assert_eq!(builds.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn an_engine_installed_by_another_build_clears_the_error() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        deferred.request();
        Worker::spawn(
            &deferred,
            ON_REQUEST,
            counted(&builds, Err("no".to_string())),
        )
        .stop_when(|| builds.load(Ordering::SeqCst) == 1 && !pending(&deferred));
        deferred.clear_failure();
        assert_eq!(deferred.status_json(), "{\"pending\":false,\"error\":null}");
    }

    #[test]
    fn a_panicking_build_does_not_stay_pending() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let rebuild = {
            let builds = builds.clone();
            move || -> Result<(usize, usize), String> {
                builds.fetch_add(1, Ordering::SeqCst);
                panic!("build panicked");
            }
        };
        deferred.request();
        Worker::spawn(&deferred, ON_REQUEST, rebuild)
            .stop_when(|| builds.load(Ordering::SeqCst) == 1 && !pending(&deferred));
        assert!(deferred.status_json().contains("stopped unexpectedly"));
    }

    #[test]
    fn a_request_or_a_stop_wakes_the_idle_worker_at_once() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let worker = Worker::spawn(&deferred, ON_REQUEST, counted(&builds, Ok((0, 0))));
        let requested = std::time::Instant::now();
        deferred.request();
        crate::testing::wait_until(
            "요청이 쉬던 작업자를 깨우지 않았습니다",
            || builds.load(Ordering::SeqCst) == 1 && !pending(&deferred),
        );
        let built = requested.elapsed();
        std::thread::sleep(Duration::from_millis(100));
        let stopped = worker.stop();
        assert!(
            built.max(stopped) < crate::threads::SHUTDOWN_POLL / 2,
            "요청과 멈추라는 신호는 쉬던 작업자를 바로 깨워야 합니다: {built:?}, {stopped:?}"
        );
    }

    #[test]
    fn a_stop_drops_the_request_the_worker_is_waiting_out() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        let pace = Pace {
            settle: Duration::from_secs(3600),
            ..ON_REQUEST
        };
        let worker = Worker::spawn(&deferred, pace, counted(&builds, Ok((0, 0))));
        deferred.request();
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            pending(&deferred),
            "요청을 모으는 동안에도 반영할 변경이 남았다고 알려야 합니다"
        );
        let stopped = worker.stop();
        assert!(
            stopped < crate::threads::SHUTDOWN_POLL / 2,
            "더 올 요청을 기다리던 작업자도 멈추라는 신호에 바로 깨야 합니다: {stopped:?}"
        );
        assert_eq!(
            builds.load(Ordering::SeqCst),
            0,
            "멈출 때 기다리던 요청은 빌드하지 않아야 합니다"
        );
    }

    #[test]
    fn the_worker_stops_on_shutdown_without_a_request() {
        let deferred = Arc::new(DeferredRebuild::default());
        let builds = Arc::new(AtomicUsize::new(0));
        Worker::spawn(&deferred, ON_REQUEST, counted(&builds, Ok((0, 0)))).stop();
        assert_eq!(builds.load(Ordering::SeqCst), 0);
        assert!(!pending(&deferred));
    }
}
