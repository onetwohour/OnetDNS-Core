//! Process supervisor. The parent loads no filters or caches, so it survives a child that runs
//! out of memory or is killed, and restarts it. It gives up when startup keeps failing.

#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
use std::time::Duration;

#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
const BASE_RESTART_DELAY: Duration = Duration::from_millis(10);
#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
const MAX_RESTART_DELAY: Duration = Duration::from_secs(5);
#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
/// Running this long resets the restart delay.
const STABLE_RUNTIME: Duration = Duration::from_secs(30);
#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
const MAX_STARTUP_FAILURES: u32 = 5;

#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestartDecision {
    RestartAfter(Duration),
    GiveUp,
}

#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
#[derive(Default)]
struct RestartPolicy {
    crash_streak: u32,
    startup_failures: u32,
}

#[cfg(any(test, target_os = "linux", target_os = "macos", windows))]
impl RestartPolicy {
    /// Reaching ready clears the failure count, or occasional crashes of a long-running server
    /// would add up to giving up.
    fn child_exited(&mut self, ready: bool, runtime: Duration) -> RestartDecision {
        if !ready {
            self.startup_failures = self.startup_failures.saturating_add(1);
            if self.startup_failures >= MAX_STARTUP_FAILURES {
                return RestartDecision::GiveUp;
            }
        } else {
            self.startup_failures = 0;
        }

        if runtime >= STABLE_RUNTIME {
            self.crash_streak = 0;
        }
        let shift = self.crash_streak.min(9);
        self.crash_streak = self.crash_streak.saturating_add(1);
        let delay = BASE_RESTART_DELAY
            .saturating_mul(1u32 << shift)
            .min(MAX_RESTART_DELAY);
        RestartDecision::RestartAfter(delay)
    }
}

/// The successor runs beside the current worker until it takes over, so it needs about as much
/// memory again. `memory` is what the system has available and the worker uses; figures that cannot
/// be read do not stop it.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn room_for_successor(memory: Option<(u64, u64)>) -> Result<(), String> {
    match memory {
        Some((available, used)) if available < used => Err(format!(
            "{} MiB of memory is available, and the new version needs about {} MiB beside the running one",
            available >> 20,
            used >> 20
        )),
        _ => Ok(()),
    }
}

/// How this process runs under the supervisor that started it.
#[derive(Default)]
pub struct Joined {
    /// Tells the supervisor this process is ready. None without a supervisor.
    pub ready: Option<Box<dyn FnOnce() + Send>>,
    /// Set for a successor: waits until the process it takes over from lets go of the terminal.
    pub console: Option<crate::tui::Wait>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod channel;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod supervise;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod worker;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix as sys;
#[cfg(windows)]
use windows as sys;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) use sys::{own_cpu_time, own_memory};

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use supervise::run;
#[cfg(windows)]
pub use supervise::{run_service, Ended};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use worker::{handing_over, join, settle};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) use worker::{request_successor, successor_fits, Requested};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn join(
    _links: &std::sync::Arc<crate::generation::handoff::Links>,
) -> crate::error::BoxResult<Joined> {
    Ok(Joined::default())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn settle(handed: bool, _abort: &dyn Fn() -> bool) -> bool {
    handed
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn handing_over() -> bool {
    false
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn successor_fits() -> bool {
    false
}

#[cfg(test)]
#[path = "../tests/unit/supervisor.rs"]
mod tests;
