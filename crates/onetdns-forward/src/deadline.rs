//! Time limits: a query's deadline, its share per attempt, and how long a server may stay silent.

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

pub(crate) fn deadline_after(timeout: Duration) -> Instant {
    onetdns_core::instant_after(Instant::now(), timeout)
}

/// How long to wait on a path whose round trip is not measured yet, and the least a retransmission
/// timeout may be (RFC 6298, RFC 8961).
pub(crate) const INITIAL_RTO: Duration = Duration::from_secs(1);

/// How long a server on a connection with round trip `rtt` may stay silent before the connection is
/// taken for dead: a round trip past the first retransmission, which RFC 6298 times at three round
/// trips for a first sample, and at no less than `INITIAL_RTO`.
pub(crate) fn silence_limit(rtt: Duration) -> Duration {
    rtt.saturating_add(rtt.saturating_mul(3).max(INITIAL_RTO))
}

/// The end of a try sent now on a connection kept from before: the silence limit from now, or
/// `deadline` if sooner.
pub(crate) fn kept_try_until(rtt: Duration, deadline: Instant) -> Instant {
    Instant::now()
        .checked_add(silence_limit(rtt))
        .map_or(deadline, |at| at.min(deadline))
}

#[cfg(test)]
#[path = "../tests/unit/deadline.rs"]
mod tests;
