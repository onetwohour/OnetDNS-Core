use std::time::{Duration, Instant};

/// Requests to one peer that a 16-bit message ID can tell apart.
pub(super) const MESSAGE_IDS: usize = 1 << 16;

/// RFC 6298.
pub(super) const INITIAL_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 6298 rounds a measured timeout up to this.
const MIN_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 6298 lets a backed-off timeout stop growing here.
const MAX_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Window {
    in_flight: usize,
    /// Smoothed as RFC 6298 does.
    round_trip: Option<Duration>,
    variation: Duration,
    /// Without the queue the window's own requests build at a slower peer.
    fastest: Option<Duration>,
    /// Doublings of the timeout since an answer last timed a round trip.
    backoff: u32,
    answered: usize,
    /// Set once requests were lost (RFC 5681).
    limit: Option<usize>,
    toward_limit: usize,
    /// A request sent before then was lost to the same congestion.
    halved_at: Option<Instant>,
}

impl Window {
    /// Little's law at the fastest round trip, one more for each answer as in slow start.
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

    /// Only one sent once times the round trip (Karn's rule).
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

    /// Halved once for each congestion (RFC 5681).
    pub(super) fn lost(&mut self, sent: Instant, now: Instant) {
        if self.halved_at.is_none_or(|at| sent >= at) {
            self.limit = Some((self.in_flight / 2).max(1));
            self.toward_limit = 0;
            self.halved_at = Some(now);
        }
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// `initial` until an answer has timed the round trip.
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

    /// Stays doubled until an answer times a round trip, or a slow peer never would.
    pub(super) fn expired(&mut self, waited: Duration, initial: Duration) {
        if waited >= self.timeout(initial) {
            self.backoff = self.backoff.saturating_add(1);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/zones/window.rs"]
mod tests;
