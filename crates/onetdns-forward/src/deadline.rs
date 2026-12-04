//! Time limits: a query's deadline, its share per attempt, a first try on a reused connection, and
//! how long an idle TCP connection stays reusable.

use std::time::{Duration, Instant};

/// Splits the time left across the attempts left. None when no time is left or the share is 0,
/// ending the attempts.
pub(crate) fn attempt_timeout(deadline: Instant, attempts_left: usize) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() || attempts_left == 0 {
        return None;
    }
    let divisor = u32::try_from(attempts_left).unwrap_or(u32::MAX);
    let timeout = remaining / divisor;
    (!timeout.is_zero()).then_some(timeout)
}

/// A huge configured timeout that would overflow the clock becomes an immediate expiry.
pub(crate) fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

/// A reused connection may already be dead; cutting its first try short moves to a fresh connection
/// without spending the whole budget on it.
const FIRST_TRY_CAP_DEFAULT: Duration = Duration::from_millis(1500);

const TCP_IDLE_REUSE_MAX_DEFAULT: Duration = Duration::from_secs(120);

#[cfg(test)]
thread_local! {
    static REUSE_OVERRIDE: std::cell::Cell<Option<(Duration, Duration)>> =
        const { std::cell::Cell::new(None) };
}

/// Lets tests check expiry without waiting in real time.
#[cfg(test)]
pub(crate) fn set_reuse_caps_for_test(first_try: Duration, tcp_idle: Duration) {
    REUSE_OVERRIDE.with(|c| c.set(Some((first_try, tcp_idle))));
}

#[cfg(test)]
pub(crate) fn clear_reuse_caps_for_test() {
    REUSE_OVERRIDE.with(|c| c.set(None));
}

pub(crate) fn first_try_cap() -> Duration {
    #[cfg(test)]
    if let Some((f, _)) = REUSE_OVERRIDE.with(|c| c.get()) {
        return f;
    }
    FIRST_TRY_CAP_DEFAULT
}

pub(crate) fn tcp_idle_reuse_max() -> Duration {
    #[cfg(test)]
    if let Some((_, t)) = REUSE_OVERRIDE.with(|c| c.get()) {
        return t;
    }
    TCP_IDLE_REUSE_MAX_DEFAULT
}

/// The smaller of the fixed cap and two fifths of the budget left, so a short total budget is not
/// swallowed by the fixed value.
pub(crate) fn bounded_first_try(deadline: Instant) -> Instant {
    let now = Instant::now();
    let slice = deadline.saturating_duration_since(now);
    let cap = first_try_cap().min(slice * 2 / 5);
    now.checked_add(cap).unwrap_or(deadline).min(deadline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extreme_timeout_cannot_overflow_instant_deadline() {
        let before = Instant::now();
        let deadline = deadline_after(Duration::MAX);
        assert!(deadline >= before);
        assert!(deadline <= Instant::now());
    }
}
