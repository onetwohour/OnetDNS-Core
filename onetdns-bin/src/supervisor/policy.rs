use std::time::Duration;

const BASE_RESTART_DELAY: Duration = Duration::from_millis(10);
const MAX_RESTART_DELAY: Duration = Duration::from_secs(5);
/// Running this long resets the restart delay.
const STABLE_RUNTIME: Duration = Duration::from_secs(30);
pub(super) const MAX_STARTUP_FAILURES: u32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RestartDecision {
    RestartAfter(Duration),
    GiveUp,
}

#[derive(Default)]
pub(super) struct RestartPolicy {
    crash_streak: u32,
    startup_failures: u32,
}

impl RestartPolicy {
    /// Or occasional crashes of a long-running server would add up to giving up.
    pub(super) fn child_exited(&mut self, ready: bool, runtime: Duration) -> RestartDecision {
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

/// Figures that cannot be read do not stop it.
pub(super) fn room_for_successor(memory: Option<(u64, u64)>) -> Result<(), String> {
    match memory {
        Some((available, used)) if available < used => Err(format!(
            "{} MiB of memory is available, and the new version needs about {} MiB beside the running one",
            available >> 20,
            used >> 20
        )),
        _ => Ok(()),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/supervisor/policy.rs"]
mod tests;
