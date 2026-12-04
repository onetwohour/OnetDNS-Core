//! Cumulative totals: what was carried in from saved or handed-over state plus what the shards
//! counted, and the graph history sampled from them.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use onetdns_core::{MutexExt, Transport};

use super::history::{MetricBucket, MetricHistory, MetricPoint};
use super::now_ms;
use super::shard::{Shard, Shards};

#[derive(Default)]
/// Cumulative metrics. Queries are counted in per-worker shards; the atomics hold what was carried
/// over from saved or handed-over state.
pub struct Metrics {
    pub total: AtomicU64,
    pub resolved: AtomicU64,
    pub blocked: AtomicU64,
    pub rewritten: AtomicU64,
    pub denied: AtomicU64,
    pub refused: AtomicU64,
    pub throttled: AtomicU64,
    pub servfail: AtomicU64,
    pub by_transport: [AtomicU64; Transport::COUNT],

    pub latency_sum_us: AtomicU64,
    pub latency_count: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_lookups: AtomicU64,

    /// Query log records dropped on a full shard; a rising value means collection cannot keep up.
    pub dropped_log_events: AtomicU64,
    /// Stats-only records dropped on a full shard. Totals are added before the limit is checked,
    /// so they are never lost; only top-list attribution is, so a rising value means the top lists
    /// are a sample.
    pub dropped_stat_events: AtomicU64,
    /// Live query log subscribers closed because they fell behind.
    pub dropped_stream_events: AtomicU64,
    /// Query log records dropped before they could be saved to disk. Not saved with the stats,
    /// which older versions read by exact keys.
    pub dropped_store_events: AtomicU64,
    pub persist_failures: AtomicU64,
    /// Written only by the sampler thread.
    history: Mutex<MetricHistory>,
    shards: Shards,
}

impl Metrics {
    /// Latency sum and count, cache hits and lookups: what was carried in plus every shard.
    fn latency_and_cache(&self) -> [u64; 4] {
        let mut out = self.shards.latency_and_cache();
        for (total, carried) in out.iter_mut().zip([
            &self.latency_sum_us,
            &self.latency_count,
            &self.cache_hits,
            &self.cache_lookups,
        ]) {
            *total = total.saturating_add(carried.load(Ordering::Relaxed));
        }
        out
    }

    pub(super) fn shard(&self) -> &Shard {
        self.shards.current()
    }

    pub(super) fn shards(&self) -> impl Iterator<Item = &Shard> {
        self.shards.iter()
    }

    fn counters(&self) -> MetricBucket {
        let (sharded, _) = self.shards.totals();
        let [latency_sum_us, latency_count, cache_hits, cache_lookups] = self.latency_and_cache();
        MetricBucket {
            queries: self
                .total
                .load(Ordering::Relaxed)
                .saturating_add(sharded.total),
            blocked: self
                .blocked
                .load(Ordering::Relaxed)
                .saturating_add(sharded.blocked),
            latency_sum_us,
            latency_count,
            cache_hits,
            cache_lookups,
            ..MetricBucket::default()
        }
    }

    /// Reads the totals under the history lock, so a total added while merging cannot fall between
    /// the read and the sample and show up as a spike.
    pub(super) fn sample_now(&self) {
        let now_sec = now_ms() / 1_000;
        let mut history = self.history.lock_recover();
        history.sample(self.counters(), now_sec);
    }

    pub(super) fn set_history_retention(&self, retention_secs: u64) {
        self.history.lock_recover().retention_secs = retention_secs;
    }

    pub(super) fn reset_history_baseline(&self) {
        let now_sec = now_ms() / 1_000;
        let mut history = self.history.lock_recover();
        history.reset_baseline(self.counters(), now_sec);
    }

    /// Adds totals counted elsewhere. The history baseline moves with them, so they do not read as
    /// this moment's increase.
    pub(crate) fn add_totals(&self, saved: &crate::persist::PersistedStatsSnapshot) {
        self.add_history(saved, Vec::new(), Vec::new());
    }

    /// `add_totals`, also adding the intervals of the history they were counted in.
    pub(super) fn add_history(
        &self,
        saved: &crate::persist::PersistedStatsSnapshot,
        seconds: Vec<MetricBucket>,
        minutes: Vec<MetricBucket>,
    ) {
        let mut history = self.history.lock_recover();
        for (counter, value) in [
            (&self.total, saved.total),
            (&self.resolved, saved.resolved),
            (&self.blocked, saved.blocked),
            (&self.rewritten, saved.rewritten),
            (&self.denied, saved.denied),
            (&self.refused, saved.refused),
            (&self.throttled, saved.throttled),
            (&self.servfail, saved.servfail),
            (&self.latency_sum_us, saved.latency_sum_us),
            (&self.latency_count, saved.latency_count),
            (&self.cache_hits, saved.cache_hits),
            (&self.cache_lookups, saved.cache_lookups),
            (&self.dropped_log_events, saved.dropped_log_events),
            (&self.dropped_stat_events, saved.dropped_stat_events),
            (&self.dropped_stream_events, saved.dropped_stream_events),
            (&self.persist_failures, saved.persist_failures),
        ] {
            add_saturating(counter, value);
        }
        for (counter, value) in self.by_transport.iter().zip(&saved.by_transport) {
            add_saturating(counter, *value);
        }
        let totals = MetricBucket {
            queries: saved.total,
            blocked: saved.blocked,
            latency_sum_us: saved.latency_sum_us,
            latency_count: saved.latency_count,
            cache_hits: saved.cache_hits,
            cache_lookups: saved.cache_lookups,
            ..MetricBucket::default()
        };
        history.merge(totals, seconds, minutes, now_ms() / 1_000);
    }

    /// The bin width in seconds and the points, oldest first.
    pub fn history(&self, range_secs: u64, point_count: usize) -> (u64, Vec<MetricPoint>) {
        self.sample_now();
        let now_sec = now_ms() / 1_000;
        self.history
            .lock_recover()
            .points(now_sec, range_secs, point_count)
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

    pub fn snapshot(&self) -> MetricsSnapshot {
        self.sample_now();
        self.current_snapshot()
    }

    /// Reads the current totals without adding a history sample; persistence uses it too.
    pub(crate) fn current_snapshot(&self) -> MetricsSnapshot {
        let (sharded, [dropped_log, dropped_stat]) = self.shards.totals();
        let by_transport = Transport::ALL
            .iter()
            .map(|t| {
                (
                    t.name(),
                    self.by_transport[t.index()]
                        .load(Ordering::Relaxed)
                        .saturating_add(sharded.by_transport[t.index()]),
                )
            })
            .collect();

        let [latency_sum_us, latency_count, cache_hits, cache_lookups] = self.latency_and_cache();
        let avg_latency_ms = if latency_count > 0 {
            latency_sum_us as f64 / latency_count as f64 / 1_000.0
        } else {
            0.0
        };
        let cache_hit_pct = if cache_lookups > 0 {
            cache_hits as f64 * 100.0 / cache_lookups as f64
        } else {
            0.0
        };
        MetricsSnapshot {
            total: self
                .total
                .load(Ordering::Relaxed)
                .saturating_add(sharded.total),
            resolved: self
                .resolved
                .load(Ordering::Relaxed)
                .saturating_add(sharded.resolved),
            blocked: self
                .blocked
                .load(Ordering::Relaxed)
                .saturating_add(sharded.blocked),
            rewritten: self
                .rewritten
                .load(Ordering::Relaxed)
                .saturating_add(sharded.rewritten),
            denied: self
                .denied
                .load(Ordering::Relaxed)
                .saturating_add(sharded.denied),
            refused: self
                .refused
                .load(Ordering::Relaxed)
                .saturating_add(sharded.refused),
            throttled: self
                .throttled
                .load(Ordering::Relaxed)
                .saturating_add(sharded.throttled),
            servfail: self
                .servfail
                .load(Ordering::Relaxed)
                .saturating_add(sharded.servfail),
            by_transport,
            avg_latency_ms,
            latency_sum_us,
            latency_count,
            cache_hit_pct,
            cache_hits,
            cache_lookups,
            dropped_log_events: self
                .dropped_log_events
                .load(Ordering::Relaxed)
                .saturating_add(dropped_log),
            dropped_stat_events: self
                .dropped_stat_events
                .load(Ordering::Relaxed)
                .saturating_add(dropped_stat),
            dropped_stream_events: self.dropped_stream_events.load(Ordering::Relaxed),
            dropped_store_events: self.dropped_store_events.load(Ordering::Relaxed),
            persist_failures: self.persist_failures.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MetricsSnapshot {
    pub total: u64,
    pub resolved: u64,
    pub blocked: u64,
    pub rewritten: u64,
    pub denied: u64,
    pub refused: u64,
    pub throttled: u64,
    pub servfail: u64,
    pub by_transport: Vec<(&'static str, u64)>,
    pub avg_latency_ms: f64,
    /// Raw sum, so collectors can compute the average themselves.
    pub latency_sum_us: u64,
    pub latency_count: u64,
    pub cache_hit_pct: f64,

    pub cache_hits: u64,
    pub cache_lookups: u64,
    pub dropped_log_events: u64,
    /// Only the top lists become a sample.
    pub dropped_stat_events: u64,
    pub dropped_stream_events: u64,
    pub dropped_store_events: u64,
    pub persist_failures: u64,
}

fn add_saturating(counter: &AtomicU64, value: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(value))
    });
}
