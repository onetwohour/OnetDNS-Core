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

/// A huge configured timeout that would overflow the clock becomes an immediate expiry.
pub(crate) fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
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
mod tests {
    use super::*;

    #[test]
    fn extreme_timeout_cannot_overflow_instant_deadline() {
        let before = Instant::now();
        let deadline = deadline_after(Duration::MAX);
        assert!(deadline >= before);
        assert!(deadline <= Instant::now());
    }

    #[test]
    fn a_kept_connection_is_given_one_retransmission_and_a_round_trip() {
        assert_eq!(silence_limit(Duration::ZERO), INITIAL_RTO);
        assert_eq!(
            silence_limit(Duration::from_millis(100)),
            Duration::from_millis(1100)
        );
        assert_eq!(
            silence_limit(Duration::from_millis(500)),
            Duration::from_secs(2),
            "RFC 6298 의 첫 RTO 는 왕복 세 번입니다"
        );
        assert_eq!(silence_limit(Duration::MAX), Duration::MAX);
        let deadline = Instant::now() + Duration::from_millis(10);
        assert_eq!(kept_try_until(Duration::from_secs(5), deadline), deadline);
    }
}
