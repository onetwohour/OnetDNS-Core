use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use onetdns_core::{unix_now, MutexExt, Transport};

use super::history::{GraphRange, MetricBucket, MetricHistory, MetricPoint};
use super::shard::{Shard, Shards};
use super::Action;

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
pub(super) struct Tally {
    pub(super) transport: Transport,
    pub(super) action: Action,
    pub(super) latency_us: Option<u64>,
    pub(super) cache: (u64, u64),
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
        if let Some(micros) = tally.latency_us {
            self.latency_sum_us = self.latency_sum_us.saturating_add(micros);
            self.latency_count = self.latency_count.saturating_add(1);
        }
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

#[derive(Default)]
pub struct Metrics {
    /// Kept apart from what this process counts, or graphs would show a spike.
    carried: Mutex<Totals>,
    shards: Shards,
    pub(crate) dropped_stream_events: AtomicU64,
    pub(crate) dropped_store_events: AtomicU64,
    pub(crate) persist_failures: AtomicU64,
    history: Mutex<MetricHistory>,
}

impl Metrics {
    pub(super) fn push(
        &self,
        record: &[u8],
        tally: &Tally,
        log: bool,
        stat: bool,
    ) -> Result<bool, u64> {
        self.shards.push(record, tally, log, stat)
    }

    pub(super) fn shards(&self) -> impl Iterator<Item = &Shard> {
        self.shards.iter()
    }

    fn counted_with(&self, mut shards: Totals) -> Totals {
        shards.dropped_stream_events = self.dropped_stream_events.load(Ordering::Relaxed);
        shards.dropped_store_events = self.dropped_store_events.load(Ordering::Relaxed);
        shards.persist_failures = self.persist_failures.load(Ordering::Relaxed);
        shards
    }

    fn counted(&self) -> Totals {
        self.counted_with(self.shards.totals())
    }

    pub fn snapshot(&self) -> Totals {
        self.total_of(self.shards.totals())
    }

    pub(super) fn total_of(&self, shards: Totals) -> Totals {
        let mut totals = *self.carried.lock_recover();
        totals.add(self.counted_with(shards));
        totals
    }

    pub(crate) fn carry(&self, totals: Totals) {
        self.carried.lock_recover().add(totals);
    }

    pub(super) fn sample_now(&self) -> Totals {
        let mut history = self.history.lock_recover();
        let counted = self.counted();
        history.sample(counted, unix_now());
        counted
    }

    pub(super) fn set_history_retention(&self, retention_secs: u64) {
        self.history.lock_recover().retention_secs = retention_secs;
    }

    pub(super) fn add_history(&self, seconds: Vec<MetricBucket>, minutes: Vec<MetricBucket>) {
        self.history
            .lock_recover()
            .merge(seconds, minutes, unix_now());
    }

    pub fn history(&self, range: GraphRange, now_sec: u64) -> Vec<MetricPoint> {
        self.sample_now();
        self.history.lock_recover().points(range, now_sec)
    }

    pub(super) fn with_history<R>(
        &self,
        f: impl FnOnce(&VecDeque<MetricBucket>, &VecDeque<MetricBucket>) -> R,
    ) -> R {
        let history = self.history.lock_recover();
        let (seconds, minutes) = history.intervals();
        f(seconds, minutes)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/totals.rs"]
mod tests;
