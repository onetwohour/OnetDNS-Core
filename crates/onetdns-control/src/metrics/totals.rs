//! What was counted: the shards' counters and the few counted elsewhere, the totals carried in from
//! saved or handed-over state, and the graph history sampled from what this process counts.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use onetdns_core::{unix_now, MutexExt, Transport};

use super::history::{GraphRange, MetricBucket, MetricHistory, MetricPoint};
use super::shard::{Shard, Shards};
use super::Action;

/// Everything the statistics count.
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
    /// By `Transport::index`.
    pub by_transport: [u64; Transport::COUNT],

    pub latency_sum_us: u64,
    pub latency_count: u64,
    pub cache_hits: u64,
    pub cache_lookups: u64,

    /// Query log records dropped on a full shard; a rising value means collection cannot keep up.
    pub dropped_log_events: u64,
    /// Stats-only records dropped on a full shard. Totals are added before the limit is checked,
    /// so they are never lost; only top-list attribution is, so a rising value means the top lists
    /// are a sample.
    pub dropped_stat_events: u64,
    /// Live query log subscribers closed because they fell behind.
    pub dropped_stream_events: u64,
    /// Query log records dropped before they could be saved to disk.
    pub dropped_store_events: u64,
    pub persist_failures: u64,
}

/// What one query adds to the totals. A shard adds it in one go, so no graph bin holds a query
/// without its latency.
#[derive(Debug, Clone, Copy)]
pub(super) struct Tally {
    pub(super) transport: Transport,
    pub(super) action: Action,
    /// From the start of the request to the record; none outside a timed request.
    pub(super) latency_us: Option<u64>,
    /// The request's cache lookups and hits.
    pub(super) cache: (u64, u64),
}

#[cfg(test)]
impl Tally {
    /// An untimed query that asked no cache.
    pub(super) fn bare(transport: Transport, action: Action) -> Self {
        Self {
            transport,
            action,
            latency_us: None,
            cache: (0, 0),
        }
    }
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

    /// What was counted after `earlier` was read.
    pub(crate) fn since(mut self, mut earlier: Totals) -> Totals {
        for (now, then) in self.counters().zip(earlier.counters()) {
            *now = now.saturating_sub(*then);
        }
        self
    }

    /// Counts one query, with its latency and cache lookups.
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

    /// `None` before any query was timed.
    pub fn avg_latency_ms(&self) -> Option<f64> {
        mean_ms(self.latency_sum_us, self.latency_count)
    }

    /// `None` before the cache was asked.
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

/// The totals and the graph history. Queries are counted in per-worker shards.
#[derive(Default)]
pub struct Metrics {
    /// Counted before this process, and kept apart from what it counts, so that adding to it shows
    /// in no graph as a spike.
    carried: Mutex<Totals>,
    shards: Shards,
    pub(crate) dropped_stream_events: AtomicU64,
    pub(crate) dropped_store_events: AtomicU64,
    pub(crate) persist_failures: AtomicU64,
    history: Mutex<MetricHistory>,
}

impl Metrics {
    #[cfg(test)]
    pub(super) fn shard(&self) -> &Shard {
        self.shards.current()
    }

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

    /// What this process counted, the shards' part given.
    fn counted_with(&self, mut shards: Totals) -> Totals {
        shards.dropped_stream_events = self.dropped_stream_events.load(Ordering::Relaxed);
        shards.dropped_store_events = self.dropped_store_events.load(Ordering::Relaxed);
        shards.persist_failures = self.persist_failures.load(Ordering::Relaxed);
        shards
    }

    fn counted(&self) -> Totals {
        self.counted_with(self.shards.totals())
    }

    /// Everything counted, what was carried in included.
    pub fn snapshot(&self) -> Totals {
        self.total_of(self.shards.totals())
    }

    /// [`Self::snapshot`] with what the shards had counted given, as when they were emptied.
    pub(super) fn total_of(&self, shards: Totals) -> Totals {
        let mut totals = *self.carried.lock_recover();
        totals.add(self.counted_with(shards));
        totals
    }

    /// Adds totals counted elsewhere.
    pub(crate) fn carry(&self, totals: Totals) {
        self.carried.lock_recover().add(totals);
    }

    /// Adds what was counted since the last sample to the history. Returns what this process
    /// counted so far.
    pub(super) fn sample_now(&self) -> Totals {
        let mut history = self.history.lock_recover();
        let counted = self.counted();
        history.sample(counted, unix_now());
        counted
    }

    pub(super) fn set_history_retention(&self, retention_secs: u64) {
        self.history.lock_recover().retention_secs = retention_secs;
    }

    /// Adds the intervals another process counted.
    pub(super) fn add_history(&self, seconds: Vec<MetricBucket>, minutes: Vec<MetricBucket>) {
        self.history
            .lock_recover()
            .merge(seconds, minutes, unix_now());
    }

    /// The bins of a graph that ends at `now_sec`, oldest first.
    pub fn history(&self, range: GraphRange, now_sec: u64) -> Vec<MetricPoint> {
        self.sample_now();
        self.history.lock_recover().points(range, now_sec)
    }

    /// Runs `f` on the intervals, per second and per minute, while no sample can be added.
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
mod tests {
    use super::*;

    #[test]
    /// A file or a predecessor holds days of queries; they were not counted in this minute.
    fn carried_totals_show_in_no_graph() {
        let metrics = Metrics::default();
        let ask = || {
            let resolved = Tally::bare(Transport::Do53Udp, Action::Resolved);
            let counted = metrics.push(&[], &resolved, false, true);
            assert!(counted.is_ok());
        };
        let before = metrics.sample_now();
        ask();
        metrics.carry(Totals {
            total: 1_000_000,
            servfail: 1_000,
            ..Totals::default()
        });
        ask();
        let counted = metrics.sample_now().since(before);

        assert_eq!((counted.total, counted.servfail), (2, 0));
        assert_eq!(metrics.snapshot().total, 1_000_002);
        let graph = metrics.history(GraphRange::of(86_400).unwrap(), unix_now() + 1);
        assert_eq!(graph.iter().map(|point| point.queries).sum::<u64>(), 2);
    }

    #[test]
    fn an_average_needs_a_sample() {
        let mut totals = Totals::default();
        assert_eq!(totals.avg_latency_ms(), None);
        assert_eq!(totals.cache_hit_pct(), None);
        totals.latency_sum_us = 3_000;
        totals.latency_count = 2;
        totals.cache_lookups = 4;
        assert_eq!(totals.avg_latency_ms(), Some(1.5));
        assert_eq!(totals.cache_hit_pct(), Some(0.0));
        totals.cache_hits = 1;
        assert_eq!(totals.cache_hit_pct(), Some(25.0));
    }
}
