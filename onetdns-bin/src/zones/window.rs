//! How many requests to keep in flight to one peer, and how long to wait before sending one again:
//! as few as still get them all through in time, opened by one for each answer, so a burst leaves as
//! answers come back instead of at once, halved when requests are lost, and resent on RFC 6298's
//! timer.

use std::time::{Duration, Instant};

/// Requests to one peer that a 16-bit message ID can tell apart.
pub(super) const MESSAGE_IDS: usize = 1 << 16;

/// The resend timeout until an answer has timed the round trip (RFC 6298).
pub(super) const INITIAL_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 6298 rounds a measured timeout up to this, so an answer that is late is not resent.
const MIN_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 6298 lets a backed-off timeout stop growing here.
const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// Requests in flight to one peer, how long its answers take, and how many it answered since the
/// window last let requests go.
#[derive(Default)]
pub(super) struct Window {
    in_flight: usize,
    /// From sending a request to handling its answer, smoothed as RFC 6298 smooths round trips.
    round_trip: Option<Duration>,
    /// How far answers stray from `round_trip`, smoothed as RFC 6298 does.
    variation: Duration,
    /// The shortest round trip since the window last emptied: one without the queue the window's own
    /// requests build at a slower peer.
    fastest: Option<Duration>,
    /// Doublings of the timeout since an answer last timed a round trip.
    backoff: u32,
    answered: usize,
    /// The most in flight once requests were lost (RFC 5681).
    limit: Option<usize>,
    /// Answers in a full window toward the next step of `limit`.
    toward_limit: usize,
    /// When a loss last halved `limit`. A request sent before then was lost to the same congestion.
    halved_at: Option<Instant>,
}

impl Window {
    /// How many more may go now. The window is the fewest in flight that still get `requests`
    /// requests through within `within` at the fastest round trip (Little's law), one until the
    /// first answer, and no more than the message IDs or the limit losses set. It grows by at most
    /// one for each answer since the last call, as TCP's slow start does (RFC 5681), and lets one
    /// go when nothing is in flight.
    pub(super) fn room(&mut self, requests: usize, within: Duration) -> usize {
        let grown = self
            .answered
            .saturating_mul(2)
            .max(usize::from(self.in_flight == 0));
        self.answered = 0;
        self.size(requests, within)
            .min(self.limit.unwrap_or(MESSAGE_IDS))
            .saturating_sub(self.in_flight)
            .min(grown)
    }

    fn size(&self, requests: usize, within: Duration) -> usize {
        let Some(round_trip) = self.fastest else {
            return 1;
        };
        let needed = (requests as u128)
            .saturating_mul(round_trip.as_nanos())
            .div_ceil(within.as_nanos().max(1));
        usize::try_from(needed)
            .unwrap_or(MESSAGE_IDS)
            .clamp(1, MESSAGE_IDS)
    }

    pub(super) fn in_flight(&self) -> usize {
        self.in_flight
    }

    pub(super) fn departed(&mut self) {
        self.in_flight += 1;
    }

    /// A request left flight, answered after `round_trip` or not at all. Only the answer to a
    /// request sent once times the round trip: one resent could be answering any copy (Karn's rule).
    /// An answer to a full window raises the limit by one for each window answered, as TCP's
    /// congestion avoidance does (RFC 5681).
    pub(super) fn landed(&mut self, round_trip: Option<Duration>) {
        let full = self.limit.is_some_and(|limit| self.in_flight >= limit);
        self.in_flight = self.in_flight.saturating_sub(1);
        let Some(sample) = round_trip else {
            return;
        };
        self.answered += 1;
        self.backoff = 0;
        self.fastest = Some(match self.fastest {
            Some(fastest) if self.in_flight > 0 => fastest.min(sample),
            _ => sample,
        });
        if let Some(limit) = self.limit.as_mut().filter(|_| full) {
            self.toward_limit += 1;
            if self.toward_limit >= *limit {
                *limit = (*limit + 1).min(MESSAGE_IDS);
                self.toward_limit = 0;
            }
        }
        let (smoothed, variation) = match self.round_trip {
            None => (sample, sample / 2),
            Some(smoothed) => (
                smoothed * 7 / 8 + sample / 8,
                self.variation * 3 / 4 + smoothed.abs_diff(sample) / 4,
            ),
        };
        self.round_trip = Some(smoothed);
        self.variation = variation;
    }

    /// A request sent once at `sent` went unanswered for its timeout and leaves flight. The loss
    /// limits the window to half of what was in flight (RFC 5681), once for each congestion: a
    /// request sent before the last halving was lost to the congestion that caused it.
    pub(super) fn lost(&mut self, sent: Instant, now: Instant) {
        if self.halved_at.is_none_or(|at| sent >= at) {
            self.limit = Some((self.in_flight / 2).max(1));
            self.toward_limit = 0;
            self.halved_at = Some(now);
        }
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// How long to wait for an answer before sending a request again: RFC 6298's timeout from the
    /// round trips answers took, `initial` until one has, doubled for each expiry since.
    pub(super) fn timeout(&self, initial: Duration) -> Duration {
        let measured = match self.round_trip {
            None => initial,
            Some(smoothed) => smoothed
                .saturating_add(self.variation.saturating_mul(4))
                .max(MIN_TIMEOUT),
        };
        2u32.checked_pow(self.backoff)
            .and_then(|factor| measured.checked_mul(factor))
            .unwrap_or(MAX_TIMEOUT)
            .min(MAX_TIMEOUT)
    }

    /// A request went unanswered for `waited`. If that is the whole timeout, the timeout doubles and
    /// stays doubled until an answer times a round trip again: otherwise a peer slower than the
    /// timeout would have every request resent, and Karn's rule would leave its round trip never
    /// timed. Requests that time out together double it once, as TCP's single timer does.
    pub(super) fn expired(&mut self, waited: Duration, initial: Duration) {
        if waited >= self.timeout(initial) {
            self.backoff = self.backoff.saturating_add(1);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/zones/window.rs"]
mod tests;
