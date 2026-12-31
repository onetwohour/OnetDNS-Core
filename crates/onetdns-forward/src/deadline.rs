use std::time::{Duration, Instant};

pub(crate) fn attempt_timeout(
    deadline: Instant,
    attempts_left: usize,
    now: Instant,
) -> Option<Duration> {
    let remaining = deadline.saturating_duration_since(now);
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

/// RFC 6298, RFC 8961.
pub(crate) const INITIAL_RTO: Duration = Duration::from_secs(1);

/// Scheduling delay alone can exceed several times a near server's RTT.
pub const MIN_PATIENCE: Duration = Duration::from_millis(100);

/// RFC 8961: each wait is twice the one before.
#[derive(Clone, Copy)]
pub struct Resend {
    at: Instant,
    wait: Duration,
    resent: bool,
}

impl Resend {
    pub fn new(usual: Option<Duration>, now: Instant) -> Self {
        let wait = usual.unwrap_or(INITIAL_RTO);
        Self {
            at: onetdns_core::instant_after(now, wait),
            wait,
            resent: false,
        }
    }

    pub fn at(&self) -> Instant {
        self.at
    }

    pub fn due(&mut self, now: Instant) -> bool {
        let due = self.at <= now;
        if due {
            *self = Self {
                resent: true,
                ..Self::new(Some(self.wait.saturating_mul(2)), now)
            };
        }
        due
    }

    pub(crate) fn resent(&self) -> bool {
        self.resent
    }
}

/// A round trip past the first retransmission, which RFC 6298 puts at three.
pub(crate) fn silence_limit(rtt: Duration) -> Duration {
    rtt.saturating_add(rtt.saturating_mul(3).max(INITIAL_RTO))
}

pub(crate) fn kept_try_until(rtt: Duration, deadline: Instant) -> Instant {
    Instant::now()
        .checked_add(silence_limit(rtt))
        .map_or(deadline, |at| at.min(deadline))
}

#[cfg(test)]
#[path = "../tests/unit/deadline.rs"]
mod tests;
