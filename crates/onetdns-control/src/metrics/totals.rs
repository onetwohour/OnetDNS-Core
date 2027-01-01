use onetdns_core::Transport;

use crate::action::Action;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    pub total: u64,
    pub resolved: u64,
    pub blocked: u64,
    pub rewritten: u64,
    pub denied: u64,
    pub refused: u64,
    pub throttled: u64,
    pub servfail: u64,
    pub by_transport: [u64; Transport::COUNT],

    pub latency_sum_us: u64,
    pub latency_count: u64,
    pub cache_hits: u64,
    pub cache_lookups: u64,

    pub dropped_log_events: u64,
    pub dropped_stat_events: u64,
    pub dropped_stream_events: u64,
    pub dropped_store_events: u64,
    pub persist_failures: u64,
}

/// Added in one go, so no graph bin holds a query without its latency.
#[derive(Debug, Clone, Copy)]
pub struct Tally {
    pub transport: Transport,
    pub action: Action,
    pub latency_us: u64,
    pub cache: (u64, u64),
}

impl Totals {
    /// Every counter, so that nothing done to all of them leaves one out.
    pub(crate) fn counters(&mut self) -> impl Iterator<Item = &mut u64> {
        let Totals {
            total,
            resolved,
            blocked,
            rewritten,
            denied,
            refused,
            throttled,
            servfail,
            by_transport,
            latency_sum_us,
            latency_count,
            cache_hits,
            cache_lookups,
            dropped_log_events,
            dropped_stat_events,
            dropped_stream_events,
            dropped_store_events,
            persist_failures,
        } = self;
        [
            total,
            resolved,
            blocked,
            rewritten,
            denied,
            refused,
            throttled,
            servfail,
            latency_sum_us,
            latency_count,
            cache_hits,
            cache_lookups,
            dropped_log_events,
            dropped_stat_events,
            dropped_stream_events,
            dropped_store_events,
            persist_failures,
        ]
        .into_iter()
        .chain(by_transport)
    }

    pub(crate) fn add(&mut self, mut other: Totals) {
        for (sum, value) in self.counters().zip(other.counters()) {
            *sum = sum.saturating_add(*value);
        }
    }

    pub(crate) fn since(mut self, mut earlier: Totals) -> Totals {
        for (now, then) in self.counters().zip(earlier.counters()) {
            *now = now.saturating_sub(*then);
        }
        self
    }

    pub(super) fn count(&mut self, tally: &Tally) {
        let by_action = match tally.action {
            Action::Resolved => &mut self.resolved,
            Action::Blocked => &mut self.blocked,
            Action::Rewritten => &mut self.rewritten,
            Action::Denied => &mut self.denied,
            Action::Refused => &mut self.refused,
            Action::Throttled => &mut self.throttled,
            Action::ServFail => &mut self.servfail,
        };
        let by_transport = &mut self.by_transport[tally.transport.index()];
        for counter in [&mut self.total, by_action, by_transport] {
            *counter = counter.saturating_add(1);
        }
        self.latency_sum_us = self.latency_sum_us.saturating_add(tally.latency_us);
        self.latency_count = self.latency_count.saturating_add(1);
        let (lookups, hits) = tally.cache;
        self.cache_lookups = self.cache_lookups.saturating_add(lookups);
        self.cache_hits = self.cache_hits.saturating_add(hits);
    }

    pub fn avg_latency_ms(&self) -> Option<f64> {
        mean_ms(self.latency_sum_us, self.latency_count)
    }

    pub fn cache_hit_pct(&self) -> Option<f64> {
        percent(self.cache_hits, self.cache_lookups)
    }
}

pub(super) fn mean_ms(sum_us: u64, count: u64) -> Option<f64> {
    (count > 0).then(|| sum_us as f64 / count as f64 / 1_000.0)
}

pub(super) fn percent(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then(|| part as f64 * 100.0 / whole as f64)
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/totals.rs"]
mod tests;
