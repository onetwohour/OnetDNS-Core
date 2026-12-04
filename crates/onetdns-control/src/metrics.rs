//! Metric collection and live delivery. The data path encodes each query as a binary record into
//! a bounded per-worker shard and returns at once; a full shard drops the record but never the
//! totals, which stay exact under the shard locks. A collector thread swaps the shard buffers out
//! and feeds the top lists and the query log, which subscribers read on their own threads.
//!
//! This path must never block query handling: waiting for the collector turns metric collection
//! into an outage.

use std::collections::hash_map::RandomState;
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use onetdns_core::{json, MutexExt, Sent, SnapshotCell, Transport};
use onetdns_proto::suffix_map::SuffixMap;
use onetdns_proto::{Name, RecordType};
use std::sync::mpsc;

use crate::querylog::recent::{mask_records, RecentLog};
use crate::querylog::record::{self, flag, Entry, EventDiag, Rcode, RecordView, Tag};
use crate::querylog::store::{search, Catalog, Hits, Limits, Scan, Store};
use crate::querylog::writer::DiskLog;
use crate::querylog::LogQuery;

thread_local! {
    static REQUEST_START: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    static HOLDING_LOG: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A shard got its first record while this thread held the wakeup back.
    static WAKE_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Encoding happens here, outside the shard lock.
    static ENCODED: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static PENDING: std::cell::RefCell<Pending> = const {
        std::cell::RefCell::new(Pending {
            open: false,
            record: Vec::new(),
            transport: Transport::Do53Udp,
            action: Action::Resolved,
            stat: false,
        })
    };
}

/// The query log record kept by a [`PendingResponse`] on this thread.
struct Pending {
    open: bool,
    /// Empty when none is kept.
    record: Vec<u8>,
    transport: Transport,
    action: Action,
    stat: bool,
}

/// Keeps the first query log record this thread makes without a response size until dropped, then
/// completes it with what [`PendingResponse::sent`] says went out. The structured path records a
/// query before a transport encodes the response, so the record could not carry it otherwise.
pub struct PendingResponse<'a> {
    /// None without a recorder, or inside another one, which then keeps the record.
    recorder: Option<&'a Recorder>,
    /// What went out so far; a zone transfer sends several messages.
    bytes: usize,
    truncated: bool,
}

impl<'a> PendingResponse<'a> {
    pub fn open(recorder: Option<&'a Recorder>) -> Self {
        let recorder = recorder.filter(|_| {
            PENDING.with_borrow_mut(|pending| !std::mem::replace(&mut pending.open, true))
        });
        PendingResponse {
            recorder,
            bytes: 0,
            truncated: false,
        }
    }

    pub fn sent(&mut self, sent: Sent<'_>) {
        self.bytes = self.bytes.saturating_add(sent.wire.len());
        self.truncated |= sent.truncated;
    }
}

impl Drop for PendingResponse<'_> {
    fn drop(&mut self) {
        let Some(recorder) = self.recorder else {
            return;
        };
        // Drop must not panic, not even at thread exit.
        let _ = PENDING.try_with(|pending| {
            let Ok(mut pending) = pending.try_borrow_mut() else {
                return;
            };
            pending.open = false;
            if pending.record.is_empty() {
                return;
            }
            record::add_response(&mut pending.record, self.bytes, self.truncated);
            recorder.push(
                &pending.record,
                pending.transport,
                pending.action,
                true,
                pending.stat,
            );
            pending.record.clear();
        });
    }
}

/// 0 without a running timer.
fn current_request_latency_us() -> u64 {
    REQUEST_START
        .with(|c| c.get())
        .map(|start| start.elapsed().as_micros().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Scope guard timing a request: sets the thread-local start and restores the previous value on
/// drop, so nested requests keep the outer start.
pub struct RequestTimer {
    prev: Option<Instant>,
}

impl RequestTimer {
    pub fn start() -> Self {
        Self::start_at(Instant::now())
    }

    /// For passing the exact time the request arrived.
    pub fn start_at(start: Instant) -> Self {
        let prev = REQUEST_START.with(|c| c.replace(Some(start)));
        RequestTimer { prev }
    }

    pub fn elapsed_us(&self) -> u64 {
        current_request_latency_us()
    }
}

impl Drop for RequestTimer {
    fn drop(&mut self) {
        REQUEST_START.with(|c| c.set(self.prev));
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Action {
    Resolved,
    Blocked,
    Rewritten,
    Denied,
    Throttled,
    ServFail,
    Refused,
}

impl Action {
    /// Every query ends in exactly one of these, so the total equals their sum; leaving one out of
    /// the export leaves an unexplained residue in collectors.
    pub const ALL: [Action; 7] = [
        Action::Resolved,
        Action::Blocked,
        Action::Rewritten,
        Action::Denied,
        Action::Throttled,
        Action::ServFail,
        Action::Refused,
    ];

    /// Position in [`Action::ALL`].
    pub(crate) fn index(self) -> usize {
        self as usize
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Action::Resolved => "resolved",
            Action::Blocked => "blocked",
            Action::Rewritten => "rewritten",
            Action::Denied => "denied",
            Action::Throttled => "throttled",
            Action::ServFail => "servfail",
            Action::Refused => "refused",
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
/// Totals for one interval, the unit of history.
pub(crate) struct MetricBucket {
    /// End of the interval.
    pub(crate) ts_sec: u64,
    /// Seconds covered; per-second values divide by it.
    pub(crate) span_secs: u64,
    pub(crate) queries: u64,
    pub(crate) blocked: u64,
    pub(crate) latency_sum_us: u64,
    pub(crate) latency_count: u64,
    pub(crate) cache_hits: u64,
    pub(crate) cache_lookups: u64,
}

impl MetricBucket {
    /// Saturates instead of overflowing.
    fn add(&mut self, other: MetricBucket) {
        self.span_secs = self.span_secs.saturating_add(other.span_secs);
        self.queries = self.queries.saturating_add(other.queries);
        self.blocked = self.blocked.saturating_add(other.blocked);
        self.latency_sum_us = self.latency_sum_us.saturating_add(other.latency_sum_us);
        self.latency_count = self.latency_count.saturating_add(other.latency_count);
        self.cache_hits = self.cache_hits.saturating_add(other.cache_hits);
        self.cache_lookups = self.cache_lookups.saturating_add(other.cache_lookups);
    }
}

#[derive(Default)]
/// Second and minute resolutions are kept apart; storing a long range at one-second resolution
/// would grow memory with the range.
struct MetricHistory {
    /// Recent intervals, one per second.
    seconds: VecDeque<MetricBucket>,
    /// Older intervals, one per minute.
    minutes: VecDeque<MetricBucket>,
    /// Totals at the previous sample; deltas are taken from it.
    previous: MetricBucket,
    previous_sample_sec: u64,
    retention_secs: u64,
}

impl MetricHistory {
    /// Call right after loading saved stats; otherwise the first sample after a restart reads the
    /// whole total as that moment's increase.
    fn reset_baseline(&mut self, counters: MetricBucket, now_sec: u64) {
        self.previous = counters;
        self.previous_sample_sec = now_sec;
        self.seconds.clear();
        self.minutes.clear();
    }

    /// The delta from the previous totals is this interval's value.
    fn sample(&mut self, counters: MetricBucket, now_sec: u64) {
        let span_secs = now_sec.saturating_sub(self.previous_sample_sec).max(1);
        let delta = MetricBucket {
            ts_sec: now_sec,
            span_secs,
            queries: counters.queries.saturating_sub(self.previous.queries),
            blocked: counters.blocked.saturating_sub(self.previous.blocked),
            latency_sum_us: counters
                .latency_sum_us
                .saturating_sub(self.previous.latency_sum_us),
            latency_count: counters
                .latency_count
                .saturating_sub(self.previous.latency_count),
            cache_hits: counters.cache_hits.saturating_sub(self.previous.cache_hits),
            cache_lookups: counters
                .cache_lookups
                .saturating_sub(self.previous.cache_lookups),
        };
        self.previous = counters;
        self.previous_sample_sec = now_sec;

        if let Some(last) = self
            .seconds
            .back_mut()
            .filter(|last| last.ts_sec == now_sec)
        {
            last.add(delta);
        } else {
            self.seconds.push_back(delta);
        }
        let minute_sec = now_sec / 60 * 60;
        let minute_delta = MetricBucket {
            ts_sec: minute_sec,
            ..delta
        };
        if let Some(last) = self
            .minutes
            .back_mut()
            .filter(|last| last.ts_sec == minute_sec)
        {
            last.add(minute_delta);
        } else {
            self.minutes.push_back(minute_delta);
        }
        self.trim(now_sec);
    }

    /// Adds another process's intervals to the ones here, matching them by end time.
    fn merge(&mut self, seconds: Vec<MetricBucket>, minutes: Vec<MetricBucket>, now_sec: u64) {
        merge_buckets(&mut self.seconds, seconds);
        merge_buckets(&mut self.minutes, minutes);
        self.trim(now_sec);
    }

    fn trim(&mut self, now_sec: u64) {
        let retention_secs = if self.retention_secs == 0 {
            7 * 24 * 60 * 60
        } else {
            self.retention_secs.max(60)
        };
        let second_cutoff = now_sec.saturating_sub(retention_secs.min(3_600));
        while self
            .seconds
            .front()
            .map(|bucket| bucket.ts_sec < second_cutoff)
            .unwrap_or(false)
        {
            self.seconds.pop_front();
        }
        let minute_cutoff = now_sec.saturating_sub(retention_secs);
        while self
            .minutes
            .front()
            .map(|bucket| bucket.ts_sec < minute_cutoff)
            .unwrap_or(false)
        {
            self.minutes.pop_front();
        }
    }

    #[cfg(test)]
    fn aggregate_recent(&self, now_sec: u64, seconds: u64) -> MetricBucket {
        let cutoff = now_sec.saturating_sub(seconds);
        let mut out = MetricBucket::default();
        for bucket in self.seconds.iter().filter(|bucket| bucket.ts_sec >= cutoff) {
            out.add(*bucket);
        }
        out
    }

    /// Splits the requested range into `point_count` bins for dashboard graphs and returns the
    /// bin width in seconds with the points, oldest first.
    fn points(&self, now_sec: u64, range_secs: u64, point_count: usize) -> (u64, Vec<MetricPoint>) {
        let point_count = point_count.clamp(2, 240);
        let range_secs = range_secs.clamp(60, 7 * 24 * 60 * 60);
        // Rounding down keeps the oldest bin inside the retained records, and whole minutes keep
        // a minute record from straddling two bins.
        let width = (range_secs / point_count as u64).max(1);
        let width = if width >= 60 { width / 60 * 60 } else { width };
        // Bins start on multiples of the width, so a later call changes only the current bin.
        let current = now_sec / width;
        let first = current.saturating_sub(point_count as u64 - 1);
        let source = if range_secs <= 3_600 {
            &self.seconds
        } else {
            &self.minutes
        };
        let mut sums = vec![MetricBucket::default(); point_count];
        for bucket in source {
            let bin = bucket.ts_sec / width;
            if (first..=current).contains(&bin) {
                sums[(bin - first) as usize].add(*bucket);
            }
        }
        let mut out = Vec::with_capacity(point_count);
        for (index, sum) in sums.iter().enumerate() {
            let bin_end = (first + index as u64 + 1).saturating_mul(width);
            let avg_latency_ms = if sum.latency_count == 0 {
                0.0
            } else {
                sum.latency_sum_us as f64 / sum.latency_count as f64 / 1_000.0
            };
            let cache_hit_pct = if sum.cache_lookups == 0 {
                0.0
            } else {
                sum.cache_hits as f64 * 100.0 / sum.cache_lookups as f64
            };
            out.push(MetricPoint {
                ts_ms: bin_end.min(now_sec).saturating_mul(1_000),
                queries: sum.queries,
                blocked: sum.blocked,
                avg_latency_ms,
                cache_hit_pct,
            });
        }
        (width, out)
    }
}

/// Both sides are ordered by end time; so is the result.
fn merge_buckets(into: &mut VecDeque<MetricBucket>, from: Vec<MetricBucket>) {
    let mut merged = VecDeque::with_capacity(into.len() + from.len());
    let mut ours = std::mem::take(into).into_iter().peekable();
    let mut theirs = from.into_iter().peekable();
    loop {
        let next = match (ours.peek(), theirs.peek()) {
            (Some(a), Some(b)) if a.ts_sec == b.ts_sec => {
                let mut bucket = ours.next().unwrap_or_default();
                bucket.add(theirs.next().unwrap_or_default());
                bucket
            }
            (Some(a), Some(b)) if a.ts_sec < b.ts_sec => ours.next().unwrap_or_default(),
            (Some(_), Some(_)) | (None, Some(_)) => theirs.next().unwrap_or_default(),
            (Some(_), None) => ours.next().unwrap_or_default(),
            (None, None) => break,
        };
        merged.push_back(next);
    }
    *into = merged;
}

#[derive(Clone, Copy, Default)]
/// Counts accumulated under a stats slot lock instead of global atomics per query.
struct StatCounters {
    total: u64,
    resolved: u64,
    blocked: u64,
    rewritten: u64,
    denied: u64,
    refused: u64,
    throttled: u64,
    servfail: u64,
    by_transport: [u64; Transport::COUNT],
}

impl StatCounters {
    fn record(&mut self, transport: Transport, action: Action) {
        self.total = self.total.saturating_add(1);
        self.by_transport[transport.index()] =
            self.by_transport[transport.index()].saturating_add(1);
        let counter = match action {
            Action::Resolved => &mut self.resolved,
            Action::Blocked => &mut self.blocked,
            Action::Rewritten => &mut self.rewritten,
            Action::Denied => &mut self.denied,
            Action::Refused => &mut self.refused,
            Action::Throttled => &mut self.throttled,
            Action::ServFail => &mut self.servfail,
        };
        *counter = counter.saturating_add(1);
    }

    fn add(&mut self, other: &Self) {
        self.total = self.total.saturating_add(other.total);
        self.resolved = self.resolved.saturating_add(other.resolved);
        self.blocked = self.blocked.saturating_add(other.blocked);
        self.rewritten = self.rewritten.saturating_add(other.rewritten);
        self.denied = self.denied.saturating_add(other.denied);
        self.refused = self.refused.saturating_add(other.refused);
        self.throttled = self.throttled.saturating_add(other.throttled);
        self.servfail = self.servfail.saturating_add(other.servfail);
        for (total, value) in self.by_transport.iter_mut().zip(other.by_transport) {
            *total = total.saturating_add(value);
        }
    }
}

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
    /// The shards' counters, and the records they dropped: query log, then stats only.
    fn shard_totals(&self) -> (StatCounters, [u64; 2]) {
        let mut total = StatCounters::default();
        let mut dropped = [0u64; 2];
        for shard in self.shards.0.iter() {
            let state = shard.state.lock_recover();
            total.add(&state.counters);
            for (sum, value) in dropped.iter_mut().zip(state.dropped) {
                *sum = sum.saturating_add(value);
            }
        }
        (total, dropped)
    }

    /// Latency sum and count, cache hits and lookups: what was carried in plus every shard.
    fn latency_and_cache(&self) -> [u64; 4] {
        let mut out = [
            self.latency_sum_us.load(Ordering::Relaxed),
            self.latency_count.load(Ordering::Relaxed),
            self.cache_hits.load(Ordering::Relaxed),
            self.cache_lookups.load(Ordering::Relaxed),
        ];
        for shard in self.shards.0.iter() {
            for (total, counter) in out.iter_mut().zip([
                &shard.latency_sum_us,
                &shard.latency_count,
                &shard.cache_hits,
                &shard.cache_lookups,
            ]) {
                *total = total.saturating_add(counter.load(Ordering::Relaxed));
            }
        }
        out
    }

    fn shard(&self) -> &Shard {
        &self.shards.0[shard_index()]
    }

    fn counters(&self) -> MetricBucket {
        let (sharded, _) = self.shard_totals();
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
    fn sample_now(&self) {
        let now_sec = now_ms() / 1_000;
        let mut history = self.history.lock_recover();
        history.sample(self.counters(), now_sec);
    }

    fn set_history_retention(&self, retention_secs: u64) {
        self.history.lock_recover().retention_secs = retention_secs;
    }

    fn reset_history_baseline(&self) {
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
    fn add_history(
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
        history.previous.add(MetricBucket {
            queries: saved.total,
            blocked: saved.blocked,
            latency_sum_us: saved.latency_sum_us,
            latency_count: saved.latency_count,
            cache_hits: saved.cache_hits,
            cache_lookups: saved.cache_lookups,
            ..MetricBucket::default()
        });
        history.merge(seconds, minutes, now_ms() / 1_000);
    }

    /// The bin width in seconds and the points, oldest first.
    pub fn history(&self, range_secs: u64, point_count: usize) -> (u64, Vec<MetricPoint>) {
        self.sample_now();
        let now_sec = now_ms() / 1_000;
        self.history
            .lock_recover()
            .points(now_sec, range_secs, point_count)
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        self.sample_now();
        self.current_snapshot()
    }

    /// Reads the current totals without adding a history sample; persistence uses it too.
    pub(crate) fn current_snapshot(&self) -> MetricsSnapshot {
        let (sharded, [dropped_log, dropped_stat]) = self.shard_totals();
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
pub struct MetricPoint {
    pub ts_ms: u64,
    /// A total for the interval, not a rate.
    pub queries: u64,
    pub blocked: u64,
    pub avg_latency_ms: f64,
    pub cache_hit_pct: f64,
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

#[derive(Debug, Clone)]
pub struct QueryEvent {
    pub id: u64,
    pub ts_ms: u64,
    pub client: IpAddr,
    pub name: Option<Name>,
    pub qtype: String,
    pub transport: &'static str,
    pub action: &'static str,
    pub rcode: String,
    pub reason: String,
    pub stage: String,
    pub detail: String,

    pub answers: String,
    pub upstream: String,
    /// Empty when the rule belongs to no list.
    pub rule: String,
    pub list: String,

    pub latency_us: u64,
    /// Bits from [`flag`], without [`flag::STAT`].
    pub flags: u16,
    pub client_id: String,
    /// 0 when unknown.
    pub response_size: u16,

    pub log: bool,
    pub stat: bool,
}

/// Workers use different shards, so no lock or counter is shared by every core.
const SHARDS: usize = 16;
/// Past this, a shard drops query log records until the collector empties it.
const SHARD_LOG_CAP: usize = 512 * 1024;
/// Past this, a shard drops what only the top lists would count.
const SHARD_STAT_CAP: usize = 256 * 1024;
// Every shard and the collector's spare full, each grown to twice its cap.
const _: () = assert!((SHARDS + 1) * (SHARD_LOG_CAP + SHARD_STAT_CAP) * 2 <= 32 << 20);

/// One worker group's counters and the records waiting for the collector. Aligned so that two
/// shards never share a cache line.
#[repr(align(128))]
#[derive(Default)]
struct Shard {
    state: Mutex<ShardState>,
    /// For calls that carry no record.
    latency_sum_us: AtomicU64,
    latency_count: AtomicU64,
    cache_hits: AtomicU64,
    cache_lookups: AtomicU64,
}

#[derive(Default)]
struct ShardState {
    /// Kept when the collector empties the buffers.
    counters: StatCounters,
    /// Records a full buffer turned away: query log, then stats only.
    dropped: [u64; 2],
    /// Query log records, back to back.
    log: Vec<u8>,
    log_count: u32,
    /// Records only the top lists read, without time or tagged fields.
    stat: Vec<u8>,
}

impl ShardState {
    /// Counts the query and adds its record. Ok says whether the shard was empty before; Err,
    /// when the record did not fit, gives how many of its kind this shard has dropped.
    fn push(
        &mut self,
        record: &[u8],
        transport: Transport,
        action: Action,
        log: bool,
        stat: bool,
    ) -> Result<bool, u64> {
        if stat {
            self.counters.record(transport, action);
        }
        let was_empty = self.log.is_empty() && self.stat.is_empty();
        let (buffer, cap, dropped) = if log {
            (&mut self.log, SHARD_LOG_CAP, &mut self.dropped[0])
        } else {
            (&mut self.stat, SHARD_STAT_CAP, &mut self.dropped[1])
        };
        if buffer.len() + record.len() > cap {
            *dropped = dropped.saturating_add(1);
            return Err(*dropped);
        }
        buffer.extend_from_slice(record);
        if log {
            self.log_count += 1;
        }
        Ok(was_empty)
    }
}

struct Shards(Box<[Shard]>);

impl Default for Shards {
    fn default() -> Self {
        Self((0..SHARDS).map(|_| Shard::default()).collect())
    }
}

/// The question name, parsed or as the request carried it.
#[derive(Clone, Copy, Debug, Default)]
pub enum QueryName<'a> {
    #[default]
    None,
    Name(&'a Name),
    /// Uncompressed wire form, in any case.
    Wire(&'a [u8]),
}

impl QueryName<'_> {
    fn wire(&self) -> Option<&[u8]> {
        match self {
            QueryName::None => None,
            QueryName::Name(name) => Some(name.as_uncompressed_wire()),
            QueryName::Wire(wire) => Some(wire),
        }
    }
}

impl<'a> From<Option<&'a Name>> for QueryName<'a> {
    fn from(name: Option<&'a Name>) -> Self {
        name.map_or(QueryName::None, QueryName::Name)
    }
}

impl<'a> From<&'a Name> for QueryName<'a> {
    fn from(name: &'a Name) -> Self {
        QueryName::Name(name)
    }
}

/// A wake signal for the shards, or a request the collector answers.
enum CollectorEvent {
    /// A record entered an empty shard.
    Ready,
    /// Counts everything still queued, then replies with the state for a successor.
    Export(mpsc::SyncSender<Vec<u8>>),
    /// Counts everything still queued, then adds a predecessor's state.
    Merge(Box<crate::persist::CarriedStats>, mpsc::SyncSender<()>),
    /// Counts everything still queued, then writes the files.
    Save(mpsc::SyncSender<()>),
    /// Masks the clients already recorded and rewrites the files.
    Anonymize(AnonymizePrefixes),
}

impl QueryEvent {
    /// One JSON line; persistence and live delivery share the format.
    pub fn to_json(&self) -> String {
        let mut flags = String::new();
        for (bit, name) in record::FLAG_NAMES {
            if self.flags & bit != 0 {
                if !flags.is_empty() {
                    flags.push(',');
                }
                flags.push('"');
                flags.push_str(name);
                flags.push('"');
            }
        }
        format!(
            "{{\"id\":{},\"ts_ms\":{},\"client\":{},\"name\":{},\"qtype\":{},\"transport\":{},\"action\":{},\"rcode\":{},\"reason\":{},\"stage\":{},\"detail\":{},\"answers\":{},\"upstream\":{},\"rule\":{},\"list\":{},\"latency_us\":{},\"flags\":[{}],\"client_id\":{},\"response_size\":{}}}",
            self.id,
            self.ts_ms,
            json::escape(&self.client.to_string()),
            json::escape(&self.name.as_ref().map(Name::to_string).unwrap_or_default()),
            json::escape(&self.qtype),
            json::escape(self.transport),
            json::escape(self.action),
            json::escape(&self.rcode),
            json::escape(&self.reason),
            json::escape(&self.stage),
            json::escape(&self.detail),
            json::escape(&self.answers),
            json::escape(&self.upstream),
            json::escape(&self.rule),
            json::escape(&self.list),
            self.latency_us,
            flags,
            json::escape(&self.client_id),
            self.response_size,
        )
    }

    /// Encodes an event loaded from a saved or handed-over log.
    fn to_record(&self, out: &mut Vec<u8>) {
        record::encode(
            out,
            &Entry {
                ts_us: self.ts_ms.saturating_mul(1_000),
                latency_us: self.latency_us,
                transport: Transport::ALL
                    .into_iter()
                    .find(|transport| transport.name() == self.transport)
                    .unwrap_or(Transport::Do53Udp),
                action: Action::ALL
                    .into_iter()
                    .find(|action| action.name() == self.action)
                    .unwrap_or(Action::Resolved),
                client: self.client,
                qname: self.name.as_ref().map(Name::as_uncompressed_wire),
                qtype: record::saved_qtype(&self.qtype),
                stat: self.stat,
                diag: &EventDiag {
                    rcode: Rcode::from_name(&self.rcode),
                    reason: &self.reason,
                    stage: &self.stage,
                    detail: &self.detail,
                    answers: crate::querylog::Answers::Text(&self.answers),
                    upstream: &self.upstream,
                    rule: &self.rule,
                    list: &self.list,
                    client_id: &self.client_id,
                    flags: self.flags,
                    response_size: self.response_size,
                },
            },
        );
    }

    fn from_record(id: u64, record: &RecordView<'_>) -> Self {
        QueryEvent {
            id,
            ts_ms: record.ts_us() / 1_000,
            client: record.client(),
            name: record.name(),
            qtype: record
                .qtype()
                .map(|qtype| qtype.name().to_string())
                .unwrap_or_default(),
            transport: record.transport().name(),
            action: record.action().name(),
            rcode: record.rcode().name().into_owned(),
            reason: record.text(Tag::Reason).to_string(),
            stage: record.text(Tag::Stage).to_string(),
            detail: record.text(Tag::Detail).to_string(),
            answers: {
                let mut text = Vec::new();
                record.answers_text(&mut text);
                String::from_utf8(text).unwrap_or_default()
            },
            upstream: record.upstream().to_string(),
            rule: record.text(Tag::Rule).to_string(),
            list: record.text(Tag::List).to_string(),
            latency_us: u64::from(record.latency_us()),
            flags: record.flags() & !flag::STAT,
            client_id: record.text(Tag::ClientId).to_string(),
            response_size: record.response_size(),
            log: true,
            stat: record.flags() & flag::STAT != 0,
        }
    }
}

/// Maps to a static string, so events do not allocate one.
pub(crate) fn intern_transport(s: &str) -> &'static str {
    Transport::ALL
        .into_iter()
        .find(|t| t.name() == s)
        .map(|t| t.name())
        .unwrap_or("do53-udp")
}

pub(crate) fn intern_action(s: &str) -> &'static str {
    const NAMES: [&str; 7] = [
        "resolved",
        "blocked",
        "rewritten",
        "denied",
        "throttled",
        "servfail",
        "refused",
    ];
    NAMES.into_iter().find(|a| *a == s).unwrap_or("resolved")
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct PersistOpts {
    pub querylog_file: Option<PathBuf>,

    pub stats_file: Option<PathBuf>,

    pub flush_secs: u64,

    /// On-disk query log.
    pub querylog_store: Option<StoreOpts>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreOpts {
    pub dir: PathBuf,
    pub max_bytes: u64,
    /// If the directory cannot be opened, warn and run without it.
    pub optional: bool,
}

impl PersistOpts {
    fn enabled(&self) -> bool {
        self.querylog_file.is_some() || self.stats_file.is_some()
    }
}

#[derive(Clone)]
pub struct RecorderOpts {
    pub querylog: bool,

    /// `None` keeps whole addresses.
    pub anonymize: Option<AnonymizePrefixes>,

    pub ignored: Vec<String>,

    pub stats_retention_secs: u64,
}

impl Default for RecorderOpts {
    fn default() -> Self {
        Self {
            querylog: true,
            anonymize: None,
            ignored: vec![],
            stats_retention_secs: 0,
        }
    }
}

#[derive(Clone)]
/// The data path's recorder. record calls never block: on a full shard they drop the record and
/// return.
pub struct Recorder {
    metrics: Arc<Metrics>,
    /// Shard wakeups and requests to the collector. A send makes a wakeup system call even with no
    /// waiter, so only a record entering an empty shard while the collector idles sends one, and
    /// sustained load touches the channel at most once per drain.
    log_tx: mpsc::SyncSender<CollectorEvent>,
    /// Set while the collector idles, so the first record must wake it.
    collector_idle: Arc<AtomicBool>,
    querylog: Arc<AtomicBool>,

    /// Whether anything can read what is collected. With neither a management listener nor stats or
    /// log files, nothing can, and building an event per query is pure waste for a headless
    /// deployment.
    ///
    /// Defaults to true: unless told otherwise, collect.
    ///
    /// A live update that adds a management address must set it true. Some update paths do not
    /// rebuild the generation, so they must set it again in place.
    collecting: Arc<AtomicBool>,
    /// The collector applies it to every event it takes in.
    anonymize: Arc<AnonymizeState>,
    ignored: Arc<SnapshotCell<IgnoredNames>>,

    /// Whether the ignore list is non-empty; when empty, the list is not even loaded.
    ignored_active: Arc<AtomicBool>,
    log_cap: Arc<AtomicUsize>,
    retention_ms: Arc<AtomicU64>,
    /// The dashboard reads from here.
    recent: Arc<Mutex<RecentLog>>,
    /// Background threads, stopped when the last recorder drops.
    _runtime: Arc<RecorderRuntime>,
}

struct RecorderRuntime {
    stop: Arc<AtomicBool>,
    sampler: Mutex<Option<std::thread::JoinHandle<()>>>,
    collector: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for RecorderRuntime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self
            .sampler
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .take()
        {
            thread.thread().unpark();
            if thread.join().is_err() {
                onetdns_core::error!(event = "metrics.sampler_panicked", "History sampling thread exited unexpectedly; hourly history has a gap for this period");
            }
        }
        if let Some(thread) = self
            .collector
            .get_mut()
            .unwrap_or_else(|error| error.into_inner())
            .take()
        {
            if thread.join().is_err() {
                onetdns_core::error!(
                    event = "metrics.collector_panicked",
                    "Statistics thread exited unexpectedly; query records have a gap for this period"
                );
            }
        }
    }
}

impl Recorder {
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// Cumulative stats are kept.
    pub fn reconfigure(
        &self,
        querylog: bool,
        anonymize: Option<AnonymizePrefixes>,
        ignored: Vec<String>,
        log_cap: usize,
        retention_secs: u64,
        stats_retention_secs: u64,
    ) {
        self.querylog.store(querylog, Ordering::Release);
        let previous = self.anonymize.swap(anonymize);
        if let Some(prefixes) = anonymize.filter(|_| previous != anonymize) {
            let _ = self.log_tx.send(CollectorEvent::Anonymize(prefixes));
        }
        let ignored_active = !ignored.is_empty();
        self.ignored.store(Arc::new(IgnoredNames::new(&ignored)));

        self.ignored_active.store(ignored_active, Ordering::Release);
        self.log_cap.store(log_cap.max(1), Ordering::Release);
        let retention_ms = retention_secs.saturating_mul(1000);
        self.retention_ms.store(retention_ms, Ordering::Release);
        self.metrics.set_history_retention(stats_retention_secs);
        self.recent
            .lock_recover()
            .trim(log_cap.max(1), retention_cutoff_us(retention_ms));
    }

    /// Lets callers skip building values only the query log uses; strings built while it is off are
    /// just thrown away.
    pub fn querylog_enabled(&self) -> bool {
        self.querylog.load(Ordering::Acquire)
    }

    /// `on` when a management listener or a stats or log file exists.
    pub fn set_collecting(&self, on: bool) {
        self.collecting.store(on, Ordering::Release);
    }

    /// Lets callers skip building values only the record uses: naming and reading the clock cost
    /// something per query, so skip them when nothing can read the result.
    pub fn collecting(&self) -> bool {
        self.collecting.load(Ordering::Acquire)
    }

    /// Counts what is still queued, then returns what a successor process needs to go on counting
    /// from here: the totals and top lists, the graph history and the query log. The successor
    /// numbers query log records from here on, so the store takes no more from this process.
    pub fn export_state(&self) -> Result<Vec<u8>, String> {
        let (reply, state) = mpsc::sync_channel(1);
        self.log_tx
            .send(CollectorEvent::Export(reply))
            .map_err(|_| COLLECTOR_GONE.to_string())?;
        state.recv().map_err(|_| COLLECTOR_GONE.to_string())
    }

    /// Adds a predecessor's `export_state` to what this recorder counted. The recorder must have
    /// started without saved statistics, or they would be counted twice.
    pub fn merge_state(&self, state: &[u8]) -> Result<(), String> {
        let carried = crate::persist::decode_carried(state, Transport::COUNT)?;
        self.merge(carried)
    }

    /// Adds the saved statistics and query log, for a predecessor that ended without handing over
    /// its state. Same precondition as `merge_state`.
    pub fn merge_saved(&self, persist: &PersistOpts) -> Result<(), String> {
        let carried = crate::persist::read_saved(
            persist,
            self.log_cap.load(Ordering::Acquire).max(1),
            self.retention_ms.load(Ordering::Acquire),
            now_ms(),
            Transport::COUNT,
        );
        self.merge(carried)
    }

    /// Counts what is still queued and writes the files, for a process about to exit: the periodic
    /// save alone loses up to `persist_flush_secs` of records.
    pub fn save_now(&self) -> Result<(), String> {
        let (reply, done) = mpsc::sync_channel(1);
        self.log_tx
            .send(CollectorEvent::Save(reply))
            .map_err(|_| COLLECTOR_GONE.to_string())?;
        done.recv().map_err(|_| COLLECTOR_GONE.to_string())
    }

    fn merge(&self, carried: crate::persist::CarriedStats) -> Result<(), String> {
        let (reply, done) = mpsc::sync_channel(1);
        self.log_tx
            .send(CollectorEvent::Merge(Box::new(carried), reply))
            .map_err(|_| COLLECTOR_GONE.to_string())?;
        done.recv().map_err(|_| COLLECTOR_GONE.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    /// Derives the rcode and reason from the action and passes on to record_detailed.
    pub fn record<'n>(
        &self,
        transport: Transport,
        action: Action,
        client: IpAddr,
        name: impl Into<QueryName<'n>>,
        qtype: Option<RecordType>,
        log_client: bool,
        stat_client: bool,
    ) {
        let (rcode, reason) = match action {
            Action::ServFail => (Rcode::Code(2), "UNSPECIFIED_SERVFAIL"),
            Action::Refused | Action::Denied => (Rcode::Code(5), "POLICY_REFUSED"),
            Action::Blocked => (Rcode::Code(3), "FILTER_BLOCKED"),
            Action::Throttled => (Rcode::Dropped, "RATE_LIMITED"),
            _ => (Rcode::Code(0), ""),
        };
        self.record_detailed(
            transport,
            action,
            client,
            name,
            qtype,
            log_client,
            stat_client,
            EventDiag {
                rcode,
                reason,
                ..Default::default()
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    /// Encodes the query into this worker's shard and returns at once; on a full shard it drops
    /// the record and counts the drop. Waiting here would turn metric collection into an outage.
    pub fn record_detailed<'n>(
        &self,
        transport: Transport,
        action: Action,
        client: IpAddr,
        name: impl Into<QueryName<'n>>,
        qtype: Option<RecordType>,
        log_client: bool,
        stat_client: bool,
        diag: EventDiag,
    ) {
        // With nothing to read it, do not even count: cumulative metrics are read only through the
        // management listener, so anything added here would vanish unread.
        if !self.collecting.load(Ordering::Acquire) {
            return;
        }
        let name = name.into();
        let ignored = self.is_ignored(name);
        let log = self.querylog.load(Ordering::Acquire) && log_client && !ignored;
        let stat = stat_client && !ignored;
        if !log && !stat {
            return;
        }
        ENCODED.with_borrow_mut(|encoded| {
            encoded.clear();
            // The top lists read only the client, the name and the action, so a stats-only record
            // reads no clock and formats nothing.
            let bare = EventDiag::default();
            record::encode(
                encoded,
                &Entry {
                    ts_us: if log { now_us() } else { 0 },
                    latency_us: if log { current_request_latency_us() } else { 0 },
                    transport,
                    action,
                    client,
                    qname: name.wire(),
                    qtype,
                    stat,
                    diag: if log { &diag } else { &bare },
                },
            );
            let kept = log
                && diag.response_size == 0
                && PENDING.with_borrow_mut(|pending| {
                    if !pending.open || !pending.record.is_empty() {
                        return false;
                    }
                    std::mem::swap(&mut pending.record, encoded);
                    pending.transport = transport;
                    pending.action = action;
                    pending.stat = stat;
                    true
                });
            if !kept {
                self.push(encoded, transport, action, log, stat);
            }
        });
    }

    fn push(&self, record: &[u8], transport: Transport, action: Action, log: bool, stat: bool) {
        let pushed = self
            .metrics
            .shard()
            .state
            .lock_recover()
            .push(record, transport, action, log, stat);
        match pushed {
            Ok(true) => self.wake(),
            Ok(false) => {}
            Err(dropped) => Self::note_full(log, dropped),
        }
    }

    /// `dropped` counts one shard, so each shard warns on its own powers of two.
    fn note_full(log: bool, dropped: u64) {
        if !dropped.is_power_of_two() {
            return;
        }
        if log {
            onetdns_core::warn!(
                event = "querylog.queue_full",
                dropped,
                "Query log records are arriving faster than they are collected; some were not recorded"
            );
        } else {
            onetdns_core::warn!(
                event = "stats.slot_full",
                dropped,
                "Statistics are arriving faster than they are collected; some top domain and client counts were lost, but total query counts are intact"
            );
        }
    }

    /// Wakes an idle collector, or leaves that to `release_log` while this thread holds it.
    fn wake(&self) {
        if HOLDING_LOG.get() {
            WAKE_HELD.set(true);
        } else if self.collector_idle.swap(false, Ordering::AcqRel) {
            // A full channel means the collector already has work and drains the shards on its
            // next loop.
            let _ = self.log_tx.try_send(CollectorEvent::Ready);
        }
    }

    /// Until `release_log` on this thread, records still enter the shard but do not wake the
    /// collector. Waking it is a system call, which a worker holding responses it has yet to send
    /// should not wait for.
    pub fn hold_log(&self) {
        HOLDING_LOG.set(true);
    }

    /// Stops holding, and wakes the collector if a record arrived meanwhile.
    pub fn release_log(&self) {
        HOLDING_LOG.set(false);
        if WAKE_HELD.replace(false) {
            self.wake();
        }
    }

    pub fn record_latency_for<'n>(
        &self,
        micros: u64,
        stat_client: bool,
        name: impl Into<QueryName<'n>>,
    ) {
        if !stat_client || self.is_ignored(name.into()) {
            return;
        }
        let shard = self.metrics.shard();
        shard.latency_sum_us.fetch_add(micros, Ordering::Relaxed);
        shard.latency_count.fetch_add(1, Ordering::Relaxed);
    }

    /// A missing name never matches.
    fn is_ignored(&self, name: QueryName<'_>) -> bool {
        self.ignored_active.load(Ordering::Acquire)
            && name
                .wire()
                .is_some_and(|wire| self.ignored.load().matches(wire))
    }

    pub fn record_cache(&self, hit: bool) {
        let shard = self.metrics.shard();
        shard.cache_lookups.fetch_add(1, Ordering::Relaxed);
        if hit {
            shard.cache_hits.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The query log ignore list, matched in one walk over the name however long the list is. An
/// empty entry matches only the root; any other entry matches that name and every name under it.
struct IgnoredNames {
    root: bool,
    /// None when the list was too large to index; nothing is ignored then.
    names: Option<SuffixMap<()>>,
}

impl IgnoredNames {
    fn new(list: &[String]) -> Self {
        let mut root = false;
        let mut keys = Vec::with_capacity(list.len());
        for entry in list {
            let entry = entry.trim().trim_end_matches('.');
            if entry.is_empty() {
                root = true;
            } else if let Ok(name) = Name::from_str(entry) {
                keys.push((name.canonical_key(), ()));
            } else {
                onetdns_core::warn!(
                    event = "querylog.ignore_invalid",
                    entry = %entry,
                    "Query log ignore entry is not a DNS name and never matches"
                );
            }
        }
        keys.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        keys.dedup_by(|a, b| a.0 == b.0);
        let names = SuffixMap::new(keys).ok();
        if names.is_none() {
            onetdns_core::warn!(
                event = "querylog.ignore_too_large",
                "Query log ignore list is too large; no names are ignored"
            );
        }
        Self { root, names }
    }

    /// `wire` is an uncompressed name in any case.
    fn matches(&self, wire: &[u8]) -> bool {
        if wire == [0] {
            return self.root;
        }
        self.names.as_ref().is_some_and(|names| names.any(wire))
    }
}

/// Leading bits kept of each client address when anonymizing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnonymizePrefixes {
    pub v4: u8,
    pub v6: u8,
}

impl AnonymizePrefixes {
    pub fn mask(self, ip: IpAddr) -> IpAddr {
        let ip = ip.to_canonical();
        let prefix = if ip.is_ipv4() { self.v4 } else { self.v6 };
        onetdns_core::ipnet::mask_addr(ip, prefix)
    }
}

/// One atomic, so a reader never mixes an old and a new setting.
struct AnonymizeState(AtomicU32);

impl AnonymizeState {
    fn new(prefixes: Option<AnonymizePrefixes>) -> Self {
        Self(AtomicU32::new(Self::encode(prefixes)))
    }

    fn load(&self) -> Option<AnonymizePrefixes> {
        Self::decode(self.0.load(Ordering::Acquire))
    }

    /// Returns the previous setting.
    fn swap(&self, prefixes: Option<AnonymizePrefixes>) -> Option<AnonymizePrefixes> {
        Self::decode(self.0.swap(Self::encode(prefixes), Ordering::AcqRel))
    }

    fn encode(prefixes: Option<AnonymizePrefixes>) -> u32 {
        prefixes.map_or(0, |p| (1 << 16) | (u32::from(p.v4) << 8) | u32::from(p.v6))
    }

    fn decode(bits: u32) -> Option<AnonymizePrefixes> {
        (bits >> 16 != 0).then_some(AnonymizePrefixes {
            v4: (bits >> 8) as u8,
            v6: bits as u8,
        })
    }
}

fn mask_recorded(prefixes: AnonymizePrefixes, recent: &Mutex<RecentLog>, top: &Mutex<TopCounters>) {
    recent.lock_recover().mask(prefixes);
    let mut top = top.lock_recover();
    for (client, count) in std::mem::take(&mut top.clients) {
        let merged = top.clients.entry(prefixes.mask(client)).or_insert(0);
        *merged = merged.saturating_add(count);
    }
    // Rebuilt from the map on the next eviction.
    top.clients_heap.clear();
}

fn add_saturating(counter: &AtomicU64, value: u64) {
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(value))
    });
}

/// Min-heap for finding the smallest top-list entry quickly.
type CounterHeap<K> = std::collections::BinaryHeap<std::cmp::Reverse<(u64, K)>>;

#[derive(Default)]
pub struct TopCounters {
    pub domains: std::collections::HashMap<Name, u64>,
    pub blocked: std::collections::HashMap<Name, u64>,
    pub clients: std::collections::HashMap<IpAddr, u64>,
    domains_heap: CounterHeap<Name>,
    blocked_heap: CounterHeap<Name>,
    clients_heap: CounterHeap<IpAddr>,
    /// Misses of new names after the map reached `TOP_CAP`.
    domains_misses: u64,
    blocked_misses: u64,
    clients_misses: u64,
}

impl TopCounters {
    /// Adds counts made elsewhere. Lists over the cap keep the largest counts.
    pub(crate) fn add_counts(
        &mut self,
        domains: std::collections::HashMap<Name, u64>,
        blocked: std::collections::HashMap<Name, u64>,
        clients: std::collections::HashMap<IpAddr, u64>,
    ) {
        add_capped(&mut self.domains, domains);
        add_capped(&mut self.blocked, blocked);
        add_capped(&mut self.clients, clients);
        // Rebuilt from the maps on the next eviction.
        self.domains_heap.clear();
        self.blocked_heap.clear();
        self.clients_heap.clear();
    }
}

fn add_capped<K: Eq + std::hash::Hash + Ord>(
    map: &mut std::collections::HashMap<K, u64>,
    other: std::collections::HashMap<K, u64>,
) {
    for (key, count) in other {
        let total = map.entry(key).or_default();
        *total = total.saturating_add(count);
    }
    if map.len() <= TOP_CAP {
        return;
    }
    let mut pairs: Vec<(K, u64)> = std::mem::take(map).into_iter().collect();
    // Ties break by key so the kept entries do not vary between runs.
    pairs.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));
    pairs.truncate(TOP_CAP);
    map.extend(pairs);
}

/// Bounds memory under high-cardinality traffic.
pub(crate) const TOP_CAP: usize = 10_000;

/// Most one search reads from disk; past it, the page ends early with a cursor.
const SEARCH_BUDGET: u64 = 32 << 20;

/// Under load, shards keep draining at this interval.
const BUSY_DRAIN_INTERVAL: Duration = Duration::from_millis(1);

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Assigned on first use and kept.
    static SHARD: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

fn shard_index() -> usize {
    SHARD.with(|cell| match cell.get() {
        Some(index) => index,
        None => {
            let index = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % SHARDS;
            cell.set(Some(index));
            index
        }
    })
}

/// Rebuilt when lazily deleted entries pile up.
fn rebuild_heap<K: Eq + std::hash::Hash + Ord + Clone>(
    map: &std::collections::HashMap<K, u64>,
    heap: &mut CounterHeap<K>,
) {
    *heap = map
        .iter()
        .map(|(key, count)| std::cmp::Reverse((*count, key.clone())))
        .collect();
}

/// Once at the cap, admit a new name only every this many misses. With more distinct names than the
/// cap, every miss would remove from the map, insert, and clean the heap, and a resolver nearly
/// always sees more names than the cap. The top lists keep their meaning: a frequent name misses
/// repeatedly and soon gets in; only churn goes down.
///
/// Must be a power of two, so the modulo becomes a bit mask.
const ADMIT_EVERY_MISSES: u64 = 16;

/// A top-list key, looked up in its borrowed form so that counting a listed key does not allocate.
trait TopKey: std::borrow::Borrow<Self::Lookup> + Eq + std::hash::Hash + Ord + Clone {
    type Lookup: Eq + std::hash::Hash + ?Sized;

    /// Runs only when the key goes into the list.
    fn owned(lookup: &Self::Lookup) -> Option<Self>;
}

impl TopKey for Name {
    /// The wire form in lower case.
    type Lookup = [u8];

    fn owned(wire: &[u8]) -> Option<Self> {
        Name::from_uncompressed_wire(wire)
    }
}

impl TopKey for IpAddr {
    type Lookup = IpAddr;

    fn owned(client: &IpAddr) -> Option<Self> {
        Some(*client)
    }
}

/// Increments a key, evicting the smallest when over the cap. `misses` counts misses after the cap
/// was reached and narrows this map's admission. Memory must stay within the cap even under extreme
/// cardinality.
fn bump<K: TopKey>(
    map: &mut std::collections::HashMap<K, u64>,
    heap: &mut CounterHeap<K>,
    misses: &mut u64,
    key: &K::Lookup,
) {
    // The heap is used only when an eviction is actually admitted. At the cap with no new key, or
    // before the admission gate opens, cloning 10,000 keys and the heap memory are unnecessary.
    if let Some(v) = map.get_mut(key) {
        // The heap is read only on eviction, so increments need not clone and push keys. Eviction
        // filters stale entries by comparing counts, and the heap is rebuilt when all are filtered.
        *v = v.saturating_add(1);
        return;
    }
    if map.len() < TOP_CAP {
        if let Some(key) = K::owned(key) {
            map.insert(key, 1);
        }
        return;
    }

    // From here on is the replacement path: map delete and insert plus heap cleanup all happen
    // here, so with more distinct names than the cap, this cost would land on every query.
    *misses = misses.wrapping_add(1);
    if *misses % ADMIT_EVERY_MISSES != 0 {
        return;
    }
    let Some(key) = K::owned(key) else {
        return;
    };

    if heap.is_empty() {
        rebuild_heap(map, heap);
    }
    // Two rounds at most. If the first round yields only stale entries and empties the heap, it is
    // rebuilt; that heap matches the map's counts exactly, so the second round's first pop is
    // valid. Without this fallback, a stale heap would silently drop the new name.
    for attempt in 0..2 {
        while let Some(std::cmp::Reverse((count, candidate))) = heap.pop() {
            if map.get::<K>(&candidate) != Some(&count) {
                continue;
            }
            map.remove::<K>(&candidate);
            let next = count.saturating_add(1);
            map.insert(key.clone(), next);
            heap.push(std::cmp::Reverse((next, key)));
            return;
        }
        if attempt == 0 {
            rebuild_heap(map, heap);
        }
    }
}

fn top_n<K: std::fmt::Display>(
    map: &std::collections::HashMap<K, u64>,
    n: usize,
) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = map.iter().map(|(k, c)| (k.to_string(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

#[derive(Debug, Clone)]
pub struct TopLists {
    pub domains: Vec<(String, u64)>,
    pub blocked: Vec<(String, u64)>,
    pub clients: Vec<(String, u64)>,
}

/// Most record bytes one subscription read copies out of the ring.
const READ_BYTES: usize = 64 * 1024;

/// Reads the query log from where a client left off, then follows it. Records it has not read can
/// leave the ring; it is then closed, so the client reconnects and learns of the gap.
pub struct QuerySubscription {
    recent: Arc<Mutex<RecentLog>>,
    arrived: Arc<Condvar>,
    metrics: Arc<Metrics>,
    /// ID of the next record to read.
    next_id: u64,
    /// Records numbered below this were recorded before subscribing.
    live_from: u64,
    /// Events from before subscribing were already evicted, so some are missing.
    pub replay_gap: bool,
    closed: bool,
    copied: CopiedRecords,
}

impl QuerySubscription {
    /// Records from before subscribing are left. Until they are read, no read returns later ones.
    pub fn replaying(&self) -> bool {
        self.next_id < self.live_from
    }

    /// The next records, oldest first, waiting up to `timeout` for one. None once it fell behind.
    pub fn read(&mut self, timeout: Duration) -> Option<impl Iterator<Item = QueryEvent> + '_> {
        if self.closed {
            return None;
        }
        let deadline = Instant::now() + timeout;
        let mut recent = self.recent.lock_recover();
        loop {
            if self.next_id < recent.evicted_below() {
                drop(recent);
                self.fall_behind();
                return None;
            }
            let replaying = self.replaying();
            self.copied.clear();
            let from = recent.index_after(self.next_id.saturating_sub(1));
            for (id, record) in recent.iter_from(from) {
                let full = self.copied.bytes.len() + record.bytes().len() > READ_BYTES;
                if (replaying && id >= self.live_from) || (full && !self.copied.ids.is_empty()) {
                    break;
                }
                self.copied.push(id, &record);
            }
            if let Some(last) = self.copied.ids.last() {
                self.next_id = last.saturating_add(1);
                break;
            }
            if replaying {
                self.next_id = self.live_from;
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            recent = self
                .arrived
                .wait_timeout(recent, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        drop(recent);
        Some(self.copied.events())
    }

    fn fall_behind(&mut self) {
        self.closed = true;
        let dropped = self
            .metrics
            .dropped_stream_events
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if dropped == 1 || dropped.is_power_of_two() {
            onetdns_core::warn!(
                event = "querylog.subscriber_dropped",
                dropped,
                "Closed a slow live log subscriber"
            );
        }
    }
}

#[derive(Clone)]
/// Read-side handle for the dashboard.
pub struct Stats {
    pub metrics: Arc<Metrics>,
    pub(crate) recent: Arc<Mutex<RecentLog>>,
    /// Signalled when records reach `recent`; waited on with its lock.
    arrived: Arc<Condvar>,
    pub top: Arc<Mutex<TopCounters>>,

    retention_ms: Arc<AtomicU64>,

    anonymize: Arc<AnonymizeState>,

    persist: Arc<RwLock<PersistOpts>>,

    /// Disk writer while the store is open. Lock after `recent`; clone out before blocking calls.
    disk: Arc<Mutex<Option<Arc<DiskLog>>>>,

    /// Store contents for search; empty while closed.
    catalog: Arc<SnapshotCell<Catalog>>,
}

impl Stats {
    /// Newest first.
    pub fn recent(&self, limit: usize) -> Vec<QueryEvent> {
        let copied = {
            let recent = self.recent.lock_recover();
            CopiedRecords::of(recent.iter_from(recent.len().saturating_sub(limit)))
        };
        let mut events: Vec<QueryEvent> = copied.events().collect();
        events.reverse();
        events
    }

    /// A page of logged queries matching `query`, newest first, as JSON. Searches the query log
    /// directory while it is open, and the recent log otherwise.
    pub(crate) fn search_json(&self, query: &LogQuery, limit: usize) -> String {
        let mut hits = Hits::default();
        let open = self.disk.lock_recover().is_some();
        let catalog = self.catalog.load();
        let scan = if open {
            search(&catalog, query, limit, SEARCH_BUDGET, &mut hits)
        } else {
            self.search_recent(query, limit, &mut hits)
        };
        let mut out = String::from("{\"queries\":[");
        for (index, (id, record)) in hits.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str(&QueryEvent::from_record(id, &record).to_json());
        }
        out.push_str(&format!(
            "],\"next_before\":{},\"unreadable_blocks\":{},\"stored_bytes\":{}}}",
            scan.next_before
                .map_or_else(|| "null".to_string(), |id| id.to_string()),
            scan.unreadable,
            catalog.bytes(),
        ));
        out
    }

    /// The store search over the recent log, which `querylog_size` bounds.
    fn search_recent(&self, query: &LogQuery, limit: usize, hits: &mut Hits) -> Scan {
        let before = query.before.unwrap_or(u64::MAX);
        let limit = limit.max(1);
        let mut kept: VecDeque<(u64, Vec<u8>)> = VecDeque::new();
        let mut older = false;
        let mut text = Vec::new();
        {
            let recent = self.recent.lock_recover();
            for (id, record) in recent.iter() {
                if id >= before {
                    break;
                }
                if !query.matches(&record, &mut text) {
                    continue;
                }
                let mut bytes = Vec::new();
                if kept.len() == limit {
                    older = true;
                    bytes = kept.pop_front().map(|(_, bytes)| bytes).unwrap_or_default();
                    bytes.clear();
                }
                bytes.extend_from_slice(record.bytes());
                kept.push_back((id, bytes));
            }
        }
        for (id, bytes) in kept.iter().rev() {
            hits.push(*id, bytes);
        }
        Scan {
            next_before: kept.front().filter(|_| older).map(|(id, _)| *id),
            ..Scan::default()
        }
    }

    pub fn persist_opts(&self) -> PersistOpts {
        self.persist
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// If deleting on disk fails, memory is kept too; clearing only one would bring back records
    /// thought deleted at restart.
    pub fn clear_recent(&self) -> std::io::Result<()> {
        let querylog_file = self
            .persist
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .querylog_file
            .clone();
        let disk = self.disk.lock_recover().clone();
        if let Some(disk) = disk {
            disk.clear()?;
        }
        let mut recent = self.recent.lock_recover();
        if let Some(path) = querylog_file.as_deref() {
            crate::persist::save_querylog(path, std::iter::empty())?;
        }
        recent.clear();
        Ok(())
    }

    pub fn flush_persisted(&self) -> std::io::Result<()> {
        let persist = self.persist_opts();
        let disk = self.disk.lock_recover().clone();
        match (disk, &persist.querylog_store) {
            (Some(disk), _) => disk.sync()?,
            (None, Some(store)) if !store.optional => {
                return Err(std::io::Error::other(format!(
                    "the query log directory {} cannot be used",
                    store.dir.display()
                )));
            }
            (None, _) => {}
        }
        if let Some(path) = persist.querylog_file.as_deref() {
            let recent = self.recent.lock_recover();
            crate::persist::save_querylog(path, events(&recent))?;
        }
        if let Some(path) = persist.stats_file.as_deref() {
            let top = self.top.lock_recover();
            crate::persist::save_stats(path, &self.metrics, &top)?;
        }
        Ok(())
    }

    /// Saves the last state before persistence is turned off.
    pub fn reconfigure_persist(&self, persist: PersistOpts) -> std::io::Result<()> {
        let mut current_guard = self
            .persist
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = current_guard.clone();
        if current == persist {
            return Ok(());
        }
        self.reconfigure_store(&current, &persist)?;

        let querylog_path_changed = current.querylog_file != persist.querylog_file;
        if querylog_path_changed {
            if let Some(path) = current.querylog_file.as_deref() {
                let recent = self.recent.lock_recover();
                if let Err(error) = crate::persist::save_querylog(path, events(&recent)) {
                    self.metrics
                        .persist_failures
                        .fetch_add(1, Ordering::Relaxed);
                    onetdns_core::warn!(
                        event = "querylog.previous_path_final_flush_failed",
                        path = %path.display(),
                        %error,
                        "Could not save the final state to the old query log file; switching to the new configuration anyway"
                    );
                }
            }
            if let Some(path) = persist.querylog_file.as_deref() {
                let recent = self.recent.lock_recover();
                crate::persist::save_querylog(path, events(&recent))?;
            }
        }

        let stats_path_changed = current.stats_file != persist.stats_file;
        if stats_path_changed {
            if let Some(path) = current.stats_file.as_deref() {
                let top = self.top.lock_recover();
                if let Err(error) = crate::persist::save_stats(path, &self.metrics, &top) {
                    self.metrics
                        .persist_failures
                        .fetch_add(1, Ordering::Relaxed);
                    onetdns_core::warn!(
                        event = "stats.previous_path_final_flush_failed",
                        path = %path.display(),
                        %error,
                        "Could not save the final state to the old statistics file; switching to the new configuration anyway"
                    );
                }
            }
            if let Some(path) = persist.stats_file.as_deref() {
                let top = self.top.lock_recover();
                crate::persist::save_stats(path, &self.metrics, &top)?;
            }
        }
        *current_guard = persist;
        Ok(())
    }

    /// Keeps the query log records trimmed from memory until a store opens, for a successor that
    /// serves before its predecessor releases the store.
    pub fn hold_for_store(&self) {
        let mut recent = self.recent.lock_recover();
        let from = recent.next_id();
        recent.hold_from(from, &self.metrics);
    }

    /// Reopens the store only when its directory changes. What is logged while none is open
    /// waits for the next one.
    fn reconfigure_store(&self, current: &PersistOpts, next: &PersistOpts) -> std::io::Result<()> {
        if let (Some(open), Some(wanted)) = (&current.querylog_store, &next.querylog_store) {
            if open.dir == wanted.dir {
                if let Some(disk) = self.disk.lock_recover().as_ref() {
                    disk.set_max_bytes(wanted.max_bytes);
                    disk.set_flush_secs(next.flush_secs);
                    return Ok(());
                }
            }
        }
        if current.querylog_store == next.querylog_store
            && self.disk.lock_recover().is_some() == next.querylog_store.is_some()
        {
            return Ok(());
        }
        if next.querylog_store.is_some() {
            self.hold_for_store();
        }
        self.close_store();
        let opened = match &next.querylog_store {
            None => Ok(()),
            Some(opts) => match open_store(opts, &self.catalog, &self.retention_ms) {
                Ok(store) => self.start_store(store, opts, next.flush_secs),
                Err(error) if opts.optional => {
                    warn_store_unusable(opts, &error);
                    Ok(())
                }
                Err(error) => Err(error),
            },
        };
        // With no store open, nothing will take what was held.
        if self.disk.lock_recover().is_none() {
            self.recent.lock_recover().drop_hold();
        }
        opened
    }

    /// Starts the writer, which first writes the records in memory the store does not have.
    fn start_store(&self, store: Store, opts: &StoreOpts, flush_secs: u64) -> std::io::Result<()> {
        let base = store.next_id();
        let disk = DiskLog::start(
            store,
            opts.max_bytes,
            flush_secs,
            self.retention_ms.clone(),
            self.metrics.clone(),
        )?;
        let mut recent = self.recent.lock_recover();
        // Records in memory are already masked when anonymization is on.
        let masked = self.anonymize.load();
        recent.release(base, |id, record| disk.catch_up(id, record.bytes(), masked));
        recent.advance_to(base);
        *self.disk.lock_recover() = Some(Arc::new(disk));
        Ok(())
    }

    fn close_store(&self) {
        let disk = self.disk.lock_recover().take();
        if let Some(Err(error)) = disk.map(|disk| disk.close()) {
            self.metrics
                .persist_failures
                .fetch_add(1, Ordering::Relaxed);
            onetdns_core::warn!(
                event = "querylog.store_close_failed",
                %error,
                "Could not finish writing the query log to disk before closing it"
            );
        }
        self.catalog.store(Arc::new(Catalog::default()));
    }

    /// Replays what was missed after `last_id` first, or the whole ring without one. If some of
    /// that is already gone, it says so; skipping silently, the subscriber would not know anything
    /// was lost.
    pub fn subscribe_after(&self, last_id: Option<u64>) -> QuerySubscription {
        let recent = self.recent.lock_recover();
        let live_from = recent.next_id();
        let (start, replay_gap) = match last_id.filter(|id| *id > 0) {
            None => (recent.first_id().unwrap_or(live_from), false),
            Some(id) => match id.saturating_add(1) {
                from if from > live_from => (live_from, true),
                from => (from, !recent.holds_from(from)),
            },
        };
        let next_id = start.max(recent.evicted_below());
        drop(recent);
        QuerySubscription {
            recent: self.recent.clone(),
            arrived: self.arrived.clone(),
            metrics: self.metrics.clone(),
            next_id,
            live_from,
            replay_gap,
            closed: false,
            copied: CopiedRecords::default(),
        }
    }

    pub fn top(&self, n: usize) -> TopLists {
        let t = self.top.lock_recover();
        TopLists {
            domains: top_n(&t.domains, n),
            blocked: top_n(&t.blocked, n),
            clients: top_n(&t.clients, n),
        }
    }
}

/// What the collector needs to take records in.
struct Collect<'a> {
    metrics: &'a Metrics,
    top: &'a Mutex<TopCounters>,
    recent: &'a Mutex<RecentLog>,
    arrived: &'a Condvar,
    disk: &'a Mutex<Option<Arc<DiskLog>>>,
    anonymize: &'a AnonymizeState,
    retention_ms: &'a AtomicU64,
    log_cap: &'a AtomicUsize,
}

impl Collect<'_> {
    /// Empties every shard into the top lists and the query log, then wakes subscribers. `spare` is
    /// swapped with each shard's buffers, so neither side allocates again. True if any shard had
    /// records.
    fn drain(&self, spare: &mut (Vec<u8>, Vec<u8>)) -> bool {
        let (mut seen, mut logged) = (false, false);
        for shard in self.metrics.shards.0.iter() {
            let mut state = shard.state.lock_recover();
            if state.log.is_empty() && state.stat.is_empty() {
                continue;
            }
            std::mem::swap(&mut state.log, &mut spare.0);
            std::mem::swap(&mut state.stat, &mut spare.1);
            let log_count = std::mem::take(&mut state.log_count) as usize;
            drop(state);
            seen = true;
            let masked = self.anonymize.load();
            if let Some(prefixes) = masked {
                mask_records(&mut spare.0, prefixes);
                mask_records(&mut spare.1, prefixes);
            }
            logged |= !spare.0.is_empty();
            self.take_log(&spare.0, log_count, masked);
            if !spare.1.is_empty() {
                let mut top = self.top.lock_recover();
                for record in records(&spare.1) {
                    count_record(&record, &mut top);
                }
            }
            spare.0.clear();
            spare.1.clear();
        }
        if logged {
            self.arrived.notify_all();
        }
        seen
    }

    /// Assigns IDs, counts top lists, keeps the last `log_cap` records and queues all for disk.
    fn take_log(&self, bytes: &[u8], count: usize, masked: Option<AnonymizePrefixes>) {
        if bytes.is_empty() {
            return;
        }
        let log_cap = self.log_cap.load(Ordering::Acquire).max(1);
        let mut recent = self.recent.lock_recover();
        // A store about to open needs them all; the trim below hands it the older ones.
        let keep_from = if recent.holding() {
            0
        } else {
            count.saturating_sub(log_cap)
        };
        let mut top = self.top.lock_recover();
        let first_id = recent.next_id();
        let (mut taken, mut end, mut keep_at) = (0, 0, 0);
        for record in records(bytes) {
            if taken == keep_from {
                keep_at = end;
            }
            if record.flags() & flag::STAT != 0 {
                count_record(&record, &mut top);
            }
            end += record.bytes().len();
            taken += 1;
        }
        if let Some(disk) = self.disk.lock_recover().as_ref() {
            disk.push(first_id, &bytes[..end], taken, masked);
        }
        // When the batch alone fills the ring, the records before its last `log_cap` never reach
        // it, and the trim below removes all older ones.
        recent.skip_dropped(first_id.saturating_add(keep_from.min(taken) as u64));
        if taken > keep_from {
            recent.push(
                first_id.saturating_add(keep_from as u64),
                &bytes[keep_at..end],
                taken - keep_from,
            );
        }
        let retention_ms = self.retention_ms.load(Ordering::Acquire);
        recent.trim(log_cap, retention_cutoff_us(retention_ms));
    }
}

/// Records copied out of the ring so conversion runs without its lock.
#[derive(Default)]
struct CopiedRecords {
    ids: Vec<u64>,
    bytes: Vec<u8>,
}

impl CopiedRecords {
    fn of<'a>(picked: impl IntoIterator<Item = (u64, RecordView<'a>)>) -> Self {
        let mut copied = CopiedRecords::default();
        for (id, record) in picked {
            copied.push(id, &record);
        }
        copied
    }

    fn push(&mut self, id: u64, record: &RecordView<'_>) {
        self.ids.push(id);
        self.bytes.extend_from_slice(record.bytes());
    }

    fn clear(&mut self) {
        self.ids.clear();
        self.bytes.clear();
    }

    fn events(&self) -> impl Iterator<Item = QueryEvent> + '_ {
        self.ids
            .iter()
            .zip(records(&self.bytes))
            .map(|(id, record)| QueryEvent::from_record(*id, &record))
    }
}

/// The ring as events, oldest first.
fn events(recent: &RecentLog) -> impl Iterator<Item = QueryEvent> + '_ {
    recent
        .iter()
        .map(|(id, record)| QueryEvent::from_record(id, &record))
}

/// Builds a ring from saved events; events whose ID does not increase are skipped.
fn recent_from_events<'a>(events: impl IntoIterator<Item = &'a QueryEvent>) -> RecentLog {
    let mut recent = RecentLog::default();
    let mut encoded = Vec::new();
    let mut last_id = 0;
    for event in events {
        if event.id <= last_id {
            continue;
        }
        last_id = event.id;
        encoded.clear();
        event.to_record(&mut encoded);
        recent.push(event.id, &encoded, 1);
    }
    recent
}

fn open_store(
    opts: &StoreOpts,
    catalog: &Arc<SnapshotCell<Catalog>>,
    retention_ms: &AtomicU64,
) -> std::io::Result<Store> {
    let limits = Limits {
        max_bytes: opts.max_bytes,
        retention_us: retention_ms.load(Ordering::Relaxed).saturating_mul(1_000),
    };
    let (store, problems) = Store::open(&opts.dir, limits, catalog.clone())?;
    for problem in problems {
        onetdns_core::warn!(event = "querylog.segment_unreadable", %problem, "Skipping an unreadable query log segment; it is left in place");
    }
    Ok(store)
}

fn warn_store_unusable(opts: &StoreOpts, error: &std::io::Error) {
    onetdns_core::warn!(
        event = "querylog.store_unusable",
        dir = %opts.dir.display(),
        %error,
        "Could not open the query log directory; queries are not saved to disk"
    );
}

/// Fills the ring from the store. An empty store first imports the saved JSONL log.
fn initial_log(
    store: Option<Store>,
    catalog: &SnapshotCell<Catalog>,
    saved: &VecDeque<QueryEvent>,
    log_cap: usize,
    retention_ms: u64,
) -> (RecentLog, Option<Store>) {
    let mut recent = RecentLog::default();
    let Some(mut store) = store else {
        return (recent_from_events(saved), None);
    };
    if store.next_id() == 0 {
        recent = recent_from_events(saved);
        if let Err(error) = store.update_mask_marker(None) {
            onetdns_core::warn!(event = "querylog.import_failed", %error, "Could not import the saved query log file into the query log directory");
            recent.advance_to(store.next_id());
            return (recent, Some(store));
        }
        let mut run = Vec::new();
        let mut run_first = 0;
        let mut run_count = 0u32;
        let mut ids = recent
            .iter()
            .map(|(id, record)| (id, record.bytes()))
            .peekable();
        while let Some((id, bytes)) = ids.next() {
            if run_count == 0 {
                run_first = id;
            }
            run.extend_from_slice(bytes);
            run_count += 1;
            if ids.peek().is_none_or(|(next, _)| *next != id + 1) {
                if let Err(error) = store.append(run_first, &run, run_count, now_us()) {
                    onetdns_core::warn!(event = "querylog.import_failed", %error, "Could not import the saved query log file into the query log directory");
                    break;
                }
                run.clear();
                run_count = 0;
            }
        }
    } else {
        let mut hits = crate::querylog::store::Hits::default();
        crate::querylog::store::search(
            &catalog.load(),
            &LogQuery::default(),
            log_cap,
            u64::MAX,
            &mut hits,
        );
        let mut newest: Vec<(u64, RecordView<'_>)> = hits.iter().collect();
        newest.reverse();
        for (id, record) in newest {
            recent.push(id, record.bytes(), 1);
        }
        recent.trim(log_cap, retention_cutoff_us(retention_ms));
    }
    recent.advance_to(store.next_id());
    (recent, Some(store))
}

/// Records older than this are dropped; 0 keeps them all.
fn retention_cutoff_us(retention_ms: u64) -> u64 {
    if retention_ms == 0 {
        return 0;
    }
    now_us().saturating_sub(retention_ms.saturating_mul(1_000))
}

/// The records back to back in `bytes`, up to the first that does not parse.
fn records(bytes: &[u8]) -> impl Iterator<Item = RecordView<'_>> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let record = RecordView::parse(bytes.get(at..)?)?;
        at += record.bytes().len();
        Some(record)
    })
}

fn count_record(record: &RecordView<'_>, top: &mut TopCounters) {
    let mut lower = [0u8; 255];
    process_stat_values_locked(
        &record.client(),
        record.lower_name_wire(&mut lower),
        matches!(record.action(), Action::Blocked),
        top,
    );
}

#[cfg(test)]
fn process_stat_values(
    client: &IpAddr,
    name: Option<&Name>,
    blocked_action: bool,
    top: &Arc<Mutex<TopCounters>>,
) {
    let name = name.map(Name::to_ascii_lower_name);
    let mut t = top.lock_recover();
    process_stat_values_locked(
        client,
        name.as_deref().map(Name::as_uncompressed_wire),
        blocked_action,
        &mut t,
    );
}

/// For a batch that already holds the top-list lock. `name` is the wire form in lower case.
fn process_stat_values_locked(
    client: &IpAddr,
    name: Option<&[u8]>,
    blocked_action: bool,
    t: &mut TopCounters,
) {
    let TopCounters {
        domains,
        blocked,
        clients,
        domains_heap,
        blocked_heap,
        clients_heap,
        domains_misses,
        blocked_misses,
        clients_misses,
    } = t;
    if let Some(name) = name {
        bump(domains, domains_heap, domains_misses, name);
        if blocked_action {
            bump(blocked, blocked_heap, blocked_misses, name);
        }
    }
    bump(clients, clients_heap, clients_misses, client);
}

#[derive(Clone, Copy)]
enum PersistKind {
    Querylog,
    Stats,
}

impl PersistKind {
    fn as_str(self) -> &'static str {
        match self {
            PersistKind::Querylog => "querylog",
            PersistKind::Stats => "stats",
        }
    }
}

/// Fingerprint of the last failure of one kind, and when it was reported.
struct PersistWarningState {
    /// Fingerprint, so the path itself is not kept.
    path: u64,
    /// Fingerprint, so the error text is not kept.
    message: u64,
    last: Instant,
}

/// Suppresses repeated warnings, with a fixed slot per kind.
struct PersistWarnings {
    /// Per-process seed, so input cannot choose fingerprint collisions.
    fingerprint_state: RandomState,
    querylog: Option<PersistWarningState>,
    stats: Option<PersistWarningState>,
}

impl Default for PersistWarnings {
    fn default() -> Self {
        Self {
            fingerprint_state: RandomState::new(),
            querylog: None,
            stats: None,
        }
    }
}

impl PersistWarnings {
    fn slot_mut(&mut self, kind: PersistKind) -> &mut Option<PersistWarningState> {
        match kind {
            PersistKind::Querylog => &mut self.querylog,
            PersistKind::Stats => &mut self.stats,
        }
    }

    /// Updates the fingerprint state too.
    fn should_log(&mut self, kind: PersistKind, path: &Path, message: &str, now: Instant) -> bool {
        let path = self.fingerprint_state.hash_one(("path", path));
        let message = self.fingerprint_state.hash_one(("message", message));
        let slot = self.slot_mut(kind);
        let should_log = slot
            .as_ref()
            .map(|previous| {
                previous.path != path
                    || previous.message != message
                    || now.saturating_duration_since(previous.last) >= Duration::from_secs(60)
            })
            .unwrap_or(true);
        if should_log {
            *slot = Some(PersistWarningState {
                path,
                message,
                last: now,
            });
        }
        should_log
    }

    fn clear(&mut self, kind: PersistKind) {
        *self.slot_mut(kind) = None;
    }

    #[cfg(test)]
    fn retained_slots(&self) -> usize {
        usize::from(self.querylog.is_some()) + usize::from(self.stats.is_some())
    }
}

fn persist_warning(
    warnings: &mut PersistWarnings,
    kind: PersistKind,
    path: &Path,
    error: Option<&std::io::Error>,
) {
    match error {
        Some(error) => {
            let message = error.to_string();
            let now = Instant::now();
            if warnings.should_log(kind, path, &message, now) {
                onetdns_core::warn!(event = "stats.persist_flush_failed", kind = kind.as_str(), path = %path.display(), error = %error, "Could not save the statistics or query log file");
            }
        }
        None => warnings.clear(kind),
    }
}

fn flush_persist(
    persist: &PersistOpts,
    metrics: &Metrics,
    top: &Arc<Mutex<TopCounters>>,
    buf: &Arc<Mutex<RecentLog>>,
    warnings: &mut PersistWarnings,
) {
    if let Some(p) = &persist.querylog_file {
        let b = buf.lock_recover();
        match crate::persist::save_querylog(p, events(&b)) {
            Ok(()) => persist_warning(warnings, PersistKind::Querylog, p, None),
            Err(e) => {
                metrics.persist_failures.fetch_add(1, Ordering::Relaxed);
                persist_warning(warnings, PersistKind::Querylog, p, Some(&e));
            }
        }
    }
    if let Some(p) = &persist.stats_file {
        let t = top.lock_recover();
        match crate::persist::save_stats(p, metrics, &t) {
            Ok(()) => persist_warning(warnings, PersistKind::Stats, p, None),
            Err(e) => {
                metrics.persist_failures.fetch_add(1, Ordering::Relaxed);
                persist_warning(warnings, PersistKind::Stats, p, Some(&e));
            }
        }
    }
}

const COLLECTOR_GONE: &str = "The statistics thread is not running";

/// The predecessor's events come first with their IDs; the ones counted here follow, numbered after
/// them. Nothing reads these IDs yet, as the successor's dashboard starts after the merge.
fn merge_carried(
    carried: crate::persist::CarriedStats,
    metrics: &Metrics,
    top: &Mutex<TopCounters>,
    recent: &Mutex<RecentLog>,
    retention_ms: &AtomicU64,
    log_cap: &AtomicUsize,
) {
    let crate::persist::CarriedStats {
        mut totals,
        recent: theirs,
        next_event_id: their_next,
        seconds,
        minutes,
    } = carried;
    metrics.add_history(&totals, seconds, minutes);
    top.lock_recover().add_counts(
        std::mem::take(&mut totals.domains),
        std::mem::take(&mut totals.top_blocked),
        std::mem::take(&mut totals.clients),
    );

    let offset = their_next.saturating_sub(1);
    let mut theirs = recent_from_events(&theirs);
    theirs.advance_to(their_next);
    let mut recent = recent.lock_recover();
    let mut ours = std::mem::replace(&mut *recent, theirs);
    ours.shift_ids(offset);
    recent.append(ours);
    recent.trim(
        log_cap.load(Ordering::Acquire).max(1),
        retention_cutoff_us(retention_ms.load(Ordering::Acquire)),
    );
}

/// Creates the recorder and read handle and starts the background threads. The bounded channel
/// separates the data path from collection; that boundary keeps metrics from blocking queries.
pub fn channel(
    queue: usize,
    log_cap: usize,
    retention_secs: u64,
    opts: RecorderOpts,
    persist: PersistOpts,
) -> (Recorder, Stats) {
    let (tx, rx) = mpsc::sync_channel::<CollectorEvent>(queue.max(1));
    let anonymize = Arc::new(AnonymizeState::new(opts.anonymize));
    let anonymize_stats = anonymize.clone();
    let collector_idle = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(Metrics::default());
    let retention_ms = Arc::new(AtomicU64::new(retention_secs.saturating_mul(1000)));
    let log_cap_state = Arc::new(AtomicUsize::new(log_cap.max(1)));
    let persist_state = Arc::new(RwLock::new(persist.clone()));
    metrics.set_history_retention(opts.stats_retention_secs);

    let mut initial_events = VecDeque::<QueryEvent>::new();
    let mut initial_top = TopCounters::default();
    if let Some(p) = &persist.querylog_file {
        initial_events = crate::persist::load_querylog(
            p,
            log_cap,
            retention_ms.load(Ordering::Relaxed),
            now_ms(),
        );
    }
    if let Some(p) = &persist.stats_file {
        crate::persist::load_stats(p, &metrics, &mut initial_top);
    }
    crate::persist::number_events(&mut initial_events);
    let catalog = Catalog::cell();
    let store = persist.querylog_store.as_ref().and_then(|opts| {
        open_store(opts, &catalog, &retention_ms)
            .map_err(|error| warn_store_unusable(opts, &error))
            .ok()
    });
    let (initial_recent, store) = initial_log(
        store,
        &catalog,
        &initial_events,
        log_cap.max(1),
        retention_ms.load(Ordering::Relaxed),
    );
    drop(initial_events);
    metrics.reset_history_baseline();
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let sampled_metrics = Arc::downgrade(&metrics);
        let sampler_stop = stop.clone();
        match std::thread::Builder::new()
            .name("onetdns-metrics-sampler".into())
            .spawn(move || {
                let Some(initial_metrics) = sampled_metrics.upgrade() else {
                    return;
                };
                let initial = initial_metrics.snapshot();
                let initial_latency_sum_us = initial.latency_sum_us;
                let initial_latency_count = initial.latency_count;
                drop(initial_metrics);
                let mut seconds = 0u64;
                let mut previous_total = initial.total;
                let mut previous_blocked = initial.blocked;
                let mut previous_servfail = initial.servfail;
                let mut previous_dropped_logs = initial.dropped_log_events;
                let mut previous_dropped_stream = initial.dropped_stream_events;
                let mut previous_dropped_store = initial.dropped_store_events;
                let mut previous_persist_failures = initial.persist_failures;
                let mut previous_latency_sum_us = initial_latency_sum_us;
                let mut previous_latency_count = initial_latency_count;
                let mut previous_cache_hits = initial.cache_hits;
                let mut previous_cache_lookups = initial.cache_lookups;
                loop {
                    std::thread::park_timeout(Duration::from_secs(1));
                    if sampler_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(metrics) = sampled_metrics.upgrade() else {
                        break;
                    };
                    metrics.sample_now();
                    seconds = seconds.saturating_add(1);
                    if seconds % 60 != 0 {
                        continue;
                    }
                    let snapshot = metrics.snapshot();
                    let latency_sum_us = snapshot.latency_sum_us;
                    let latency_count = snapshot.latency_count;
                    let minute_latency_sum = latency_sum_us.saturating_sub(previous_latency_sum_us);
                    let minute_latency_count = latency_count.saturating_sub(previous_latency_count);
                    let minute_avg_latency_ms = if minute_latency_count > 0 {
                        minute_latency_sum as f64 / minute_latency_count as f64 / 1_000.0
                    } else {
                        0.0
                    };
                    let minute_cache_hits = snapshot.cache_hits.saturating_sub(previous_cache_hits);
                    let minute_cache_lookups = snapshot
                        .cache_lookups
                        .saturating_sub(previous_cache_lookups);
                    let minute_cache_hit_pct = if minute_cache_lookups > 0 {
                        minute_cache_hits as f64 * 100.0 / minute_cache_lookups as f64
                    } else {
                        0.0
                    };
                    let dropped_query_logs = snapshot
                        .dropped_log_events
                        .saturating_sub(previous_dropped_logs);
                    let dropped_live_events = snapshot
                        .dropped_stream_events
                        .saturating_sub(previous_dropped_stream);
                    let dropped_store_logs = snapshot
                        .dropped_store_events
                        .saturating_sub(previous_dropped_store);
                    let persist_failures = snapshot
                        .persist_failures
                        .saturating_sub(previous_persist_failures);
                    if snapshot.total != previous_total
                        || dropped_query_logs > 0
                        || dropped_live_events > 0
                        || dropped_store_logs > 0
                        || persist_failures > 0
                    {
                        onetdns_core::info!(
                            event = "metrics.minute_summary",
                            queries = snapshot.total.saturating_sub(previous_total),
                            blocked = snapshot.blocked.saturating_sub(previous_blocked),
                            servfail = snapshot.servfail.saturating_sub(previous_servfail),
                            total = snapshot.total,
                            avg_latency_ms = minute_avg_latency_ms,
                            cache_hit_pct = minute_cache_hit_pct,
                            dropped_query_logs,
                            dropped_live_events,
                            dropped_store_logs,
                            persist_failures,
                            "DNS activity over the last minute"
                        );
                    }
                    previous_total = snapshot.total;
                    previous_blocked = snapshot.blocked;
                    previous_servfail = snapshot.servfail;
                    previous_dropped_logs = snapshot.dropped_log_events;
                    previous_dropped_stream = snapshot.dropped_stream_events;
                    previous_dropped_store = snapshot.dropped_store_events;
                    previous_persist_failures = snapshot.persist_failures;
                    previous_latency_sum_us = latency_sum_us;
                    previous_latency_count = latency_count;
                    previous_cache_hits = snapshot.cache_hits;
                    previous_cache_lookups = snapshot.cache_lookups;
                }
            }) {
            Ok(thread) => Some(thread),
            Err(error) => {
                onetdns_core::warn!(event = "metrics.sampler_start_failed", %error, "Could not start the time-series statistics thread; time-series recording is disabled");
                None
            }
        }
    };

    let recent = Arc::new(Mutex::new(initial_recent));
    let top = Arc::new(Mutex::new(initial_top));
    let arrived = Arc::new(Condvar::new());
    let disk = Arc::new(Mutex::new(None));
    if let (Some(store), Some(opts)) = (store, &persist.querylog_store) {
        match DiskLog::start(
            store,
            opts.max_bytes,
            persist.flush_secs,
            retention_ms.clone(),
            metrics.clone(),
        ) {
            Ok(writer) => *disk.lock_recover() = Some(Arc::new(writer)),
            Err(error) => warn_store_unusable(opts, &error),
        }
    }
    let disk_c = disk.clone();

    let buf = recent.clone();
    let top_c = top.clone();
    let arrived_t = arrived.clone();
    let metrics_t = metrics.clone();
    let retention_t = retention_ms.clone();
    let log_cap_t = log_cap_state.clone();

    let persist_state_t = persist_state.clone();
    let anonymize_t = anonymize.clone();

    let collector_stop = stop.clone();
    let collector_idle_t = collector_idle.clone();
    let collector = match std::thread::Builder::new()
        .name("onetdns-metrics-collector".into())
        .spawn(move || {
            let mut last_flush = Instant::now();
            let mut dirty = false;
            let mut flush_now = false;
            let mut persist_warnings = PersistWarnings::default();
            let collect = Collect {
                metrics: &metrics_t,
                top: &top_c,
                recent: &buf,
                arrived: &arrived_t,
                disk: &disk_c,
                anonymize: &anonymize_t,
                retention_ms: &retention_t,
                log_cap: &log_cap_t,
            };
            let mut spare = (Vec::new(), Vec::new());
            let mut drain_slots = || collect.drain(&mut spare);

            // Also the drain period when idle. Too long and shards overflow, turning stats into a
            // sample: total shard capacity must exceed the queries arriving in this time.
            let poll_interval = Duration::from_millis(20);
            // If the shards had work, look again almost at once; draining only on the period lets
            // shards overflow under load.
            loop {
                let wait = if drain_slots() {
                    collector_idle_t.store(false, Ordering::Release);
                    dirty = true;
                    BUSY_DRAIN_INTERVAL
                } else {
                    // Records arriving between the first drain and the idle flag are caught by the
                    // recheck after setting it. The first record after that clears the flag and
                    // sends a wake token.
                    collector_idle_t.store(true, Ordering::Release);
                    if drain_slots() {
                        collector_idle_t.store(false, Ordering::Release);
                        dirty = true;
                        BUSY_DRAIN_INTERVAL
                    } else {
                        poll_interval
                    }
                };
                match rx.recv_timeout(wait) {
                    Ok(CollectorEvent::Ready) => {}
                    // Records may have entered a shard since the last drain.
                    Ok(CollectorEvent::Export(reply)) => {
                        drain_slots();
                        if let Some(disk) = disk_c.lock_recover().as_ref() {
                            disk.seal();
                        }
                        metrics_t.sample_now();
                        let stats_line =
                            crate::persist::stats_json(&metrics_t, &top_c.lock_recover());
                        let history = metrics_t.history.lock_recover();
                        let recent = buf.lock_recover();
                        let state = crate::persist::encode_carried(
                            &stats_line,
                            events(&recent),
                            recent.next_id(),
                            &history.seconds,
                            &history.minutes,
                        );
                        drop(recent);
                        drop(history);
                        let _ = reply.send(state);
                    }
                    Ok(CollectorEvent::Merge(carried, reply)) => {
                        drain_slots();
                        merge_carried(
                            *carried,
                            &metrics_t,
                            &top_c,
                            &buf,
                            &retention_t,
                            &log_cap_t,
                        );
                        if let Some(prefixes) = anonymize_t.load() {
                            mask_recorded(prefixes, &buf, &top_c);
                        }
                        dirty = true;
                        let _ = reply.send(());
                    }
                    Ok(CollectorEvent::Save(reply)) => {
                        drain_slots();
                        let disk = disk_c.lock_recover().clone();
                        if let Some(Err(error)) = disk.map(|disk| disk.sync()) {
                            onetdns_core::warn!(event = "querylog.store_sync_failed", %error, "Could not finish writing the query log to disk");
                        }
                        let persist = persist_state_t
                            .read()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .clone();
                        if persist.enabled() {
                            flush_persist(
                                &persist,
                                &metrics_t,
                                &top_c,
                                &buf,
                                &mut persist_warnings,
                            );
                        }
                        last_flush = Instant::now();
                        dirty = false;
                        let _ = reply.send(());
                    }
                    Ok(CollectorEvent::Anonymize(prefixes)) => {
                        mask_recorded(prefixes, &buf, &top_c);
                        if let Some(disk) = disk_c.lock_recover().as_ref() {
                            disk.mask(prefixes);
                        }
                        dirty = true;
                        // Whole addresses must not stay on disk until the next period.
                        flush_now = true;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        // Even with every sender gone, what remains in the slots is counted before
                        // exiting.
                        drain_slots();
                        let persist = persist_state_t
                            .read()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .clone();
                        if persist.enabled() {
                            flush_persist(
                                &persist,
                                &metrics_t,
                                &top_c,
                                &buf,
                                &mut persist_warnings,
                            );
                        }
                        return;
                    }
                }
                if collector_stop.load(Ordering::Acquire) {
                    drain_slots();
                    let persist = persist_state_t
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .clone();
                    if persist.enabled() {
                        flush_persist(&persist, &metrics_t, &top_c, &buf, &mut persist_warnings);
                    }
                    return;
                }
                let persist = persist_state_t
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                let flush_interval = Duration::from_secs(persist.flush_secs.max(1));
                if persist.enabled()
                    && dirty
                    && (flush_now || last_flush.elapsed() >= flush_interval)
                {
                    flush_persist(&persist, &metrics_t, &top_c, &buf, &mut persist_warnings);
                    last_flush = Instant::now();
                    dirty = false;
                }
                flush_now = false;
            }
        }) {
        Ok(thread) => Some(thread),
        Err(error) => {
            onetdns_core::warn!(event = "metrics.collector_start_failed", %error, "Could not start the statistics writer thread; query logging is disabled");
            None
        }
    };
    // Files saved while whole addresses were kept.
    if let Some(prefixes) = opts.anonymize {
        let _ = tx.send(CollectorEvent::Anonymize(prefixes));
    }
    let runtime = Arc::new(RecorderRuntime {
        stop,
        sampler: Mutex::new(sampler),
        collector: Mutex::new(collector),
    });

    (
        Recorder {
            metrics: metrics.clone(),
            log_tx: tx,
            collector_idle,
            querylog: Arc::new(AtomicBool::new(opts.querylog)),
            collecting: Arc::new(AtomicBool::new(true)),
            anonymize,
            ignored_active: Arc::new(AtomicBool::new(!opts.ignored.is_empty())),
            ignored: Arc::new(SnapshotCell::from_pointee(IgnoredNames::new(&opts.ignored))),
            log_cap: log_cap_state,
            retention_ms: retention_ms.clone(),
            recent: recent.clone(),
            _runtime: runtime,
        },
        Stats {
            metrics,
            recent,
            arrived,
            top,
            retention_ms,
            anonymize: anonymize_stats,
            persist: persist_state,
            disk,
            catalog,
        },
    )
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_us() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ask(recorder: &Recorder, name: &str, action: Action, log: bool) {
        recorder.record(
            Transport::Do53Udp,
            action,
            "192.0.2.1".parse().unwrap(),
            Some(&Name::from_str(name).unwrap()),
            Some(RecordType::A),
            log,
            true,
        );
    }

    fn logged_names(stats: &Stats) -> Vec<(u64, String)> {
        stats
            .recent
            .lock_recover()
            .iter()
            .map(|(id, record)| (id, record.name().unwrap().to_string()))
            .collect()
    }

    #[test]
    /// The store and the recent log give the same page, newest first, and the cursor goes on
    /// where the page ended.
    fn a_search_pages_through_the_store_and_the_recent_log() {
        let dir = store_dir("search");
        for persist in [with_store(&dir), PersistOpts::default()] {
            let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), persist);
            for name in ["a.example", "x.other", "b.example", "c.example"] {
                ask(&recorder, name, Action::Resolved, true);
            }
            recorder.save_now().unwrap();
            let page = |query: &LogQuery| {
                let page = json::parse(&stats.search_json(query, 2)).unwrap();
                let names: Vec<String> = page
                    .get("queries")
                    .and_then(json::Json::as_array)
                    .unwrap()
                    .iter()
                    .map(|found| found.get("name").unwrap().as_str().unwrap().to_string())
                    .collect();
                (names, page.get("next_before").and_then(json::Json::as_u64))
            };
            let (query, _) = LogQuery::from_params("domain=example").unwrap();
            let (first, next) = page(&query);
            assert_eq!(first, ["c.example.", "b.example."]);
            let (second, end) = page(&LogQuery {
                before: next,
                ..query
            });
            assert_eq!(second, ["a.example."], "커서 다음 쪽이 이어지지 않았다");
            assert_eq!(end, None);
            let (by_client, _) = page(&LogQuery::from_params("q=192.0.2.1").unwrap().0);
            assert_eq!(by_client.len(), 2, "q 가 클라이언트 주소를 찾지 못했다");
            drop((recorder, stats));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// Saved events survive encoding to records and back.
    fn saved_events_survive_the_record() {
        let event = QueryEvent {
            id: 7,
            ts_ms: 1_700_000_000_123,
            client: "2001:db8::9".parse().unwrap(),
            name: Some(Name::from_str("Saved.Example.").unwrap()),
            qtype: "UNKNOWN".into(),
            transport: Transport::DoT.name(),
            action: Action::Blocked.name(),
            rcode: "UNKNOWN(4000)".into(),
            reason: "FILTER_BLOCKED".into(),
            stage: "filter".into(),
            detail: "detail".into(),
            answers: "A 192.0.2.1 · +3 more".into(),
            upstream: "cache".into(),
            rule: "||saved.example^".into(),
            list: "ads".into(),
            latency_us: 1_234,
            flags: flag::CACHE_HIT | flag::SECURE | flag::DO,
            client_id: "laptop".into(),
            response_size: 512,
            log: true,
            stat: false,
        };
        let mut recent = RecentLog::default();
        push_event(&mut recent, event.clone());
        push_event(
            &mut recent,
            QueryEvent {
                id: 8,
                qtype: "AAAA".into(),
                rcode: "NXDOMAIN".into(),
                answers: String::new(),
                upstream: String::new(),
                flags: 0,
                ..event.clone()
            },
        );
        let back = events(&recent).collect::<Vec<_>>();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].to_json(), event.to_json());
        assert_eq!(back[1].qtype, "AAAA");
        assert_eq!(back[1].rcode, "NXDOMAIN");
        assert_eq!(back[1].upstream, "");
    }

    fn store_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "onetdns-store-{name}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn with_store(dir: &Path) -> PersistOpts {
        PersistOpts {
            flush_secs: 3_600,
            querylog_store: Some(StoreOpts {
                dir: dir.join("querylog"),
                max_bytes: 1 << 30,
                optional: false,
            }),
            ..PersistOpts::default()
        }
    }

    /// What is on disk, oldest first.
    fn stored(stats: &Stats) -> Vec<(u64, String)> {
        let mut hits = crate::querylog::store::Hits::default();
        crate::querylog::store::search(
            &stats.catalog.load(),
            &LogQuery::default(),
            usize::MAX,
            u64::MAX,
            &mut hits,
        );
        let mut found: Vec<(u64, String)> = hits
            .iter()
            .map(|(id, record)| (id, record.name().unwrap().to_string()))
            .collect();
        found.reverse();
        found
    }

    fn names_from(first_id: u64, list: &[&str]) -> Vec<(u64, String)> {
        list.iter()
            .zip(first_id..)
            .map(|(name, id)| (id, format!("{name}.")))
            .collect()
    }

    #[test]
    /// Logged queries go to disk; a restart reloads the newest and continues the IDs.
    fn logged_queries_are_kept_on_disk_across_restarts() {
        let dir = store_dir("restart");
        let (recorder, stats) = channel(64, 2, 0, RecorderOpts::default(), with_store(&dir));
        for name in ["a.example", "b.example", "c.example"] {
            ask(&recorder, name, Action::Resolved, true);
        }
        ask(&recorder, "unlogged.example", Action::Resolved, false);
        recorder.save_now().unwrap();
        assert_eq!(
            stored(&stats),
            names_from(1, &["a.example", "b.example", "c.example"])
        );
        drop((recorder, stats));

        let (recorder, stats) = channel(64, 2, 0, RecorderOpts::default(), with_store(&dir));
        assert_eq!(
            logged_names(&stats),
            names_from(2, &["b.example", "c.example"]),
            "재시작 뒤 최근 로그를 디스크에서 읽어야 한다"
        );
        ask(&recorder, "d.example", Action::Resolved, true);
        recorder.save_now().unwrap();
        assert_eq!(
            stored(&stats),
            names_from(1, &["a.example", "b.example", "c.example", "d.example"])
        );
        drop((recorder, stats));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// A JSONL log from an earlier version is imported only into an empty store.
    fn a_saved_file_is_copied_into_an_empty_store_once() {
        let dir = store_dir("import");
        std::fs::create_dir_all(&dir).unwrap();
        let file_only = PersistOpts {
            querylog_file: Some(dir.join("querylog.jsonl")),
            flush_secs: 3_600,
            ..PersistOpts::default()
        };
        let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), file_only.clone());
        ask(&recorder, "old1.example", Action::Resolved, true);
        ask(&recorder, "old2.example", Action::Blocked, true);
        recorder.save_now().unwrap();
        drop((recorder, stats));

        let both = PersistOpts {
            querylog_file: file_only.querylog_file.clone(),
            ..with_store(&dir)
        };
        let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), both.clone());
        assert_eq!(
            stored(&stats),
            names_from(1, &["old1.example", "old2.example"])
        );
        ask(&recorder, "new.example", Action::Resolved, true);
        recorder.save_now().unwrap();
        drop((recorder, stats));

        let (_recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), both);
        assert_eq!(
            stored(&stats),
            names_from(1, &["old1.example", "old2.example", "new.example"]),
            "저장소가 비어 있지 않은데 파일을 다시 가져왔다"
        );
        drop((_recorder, stats));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// A handoff writes the store without ID gaps or duplicates, also when the successor logs more
    /// before it opens the store than its ring keeps, or the predecessor logs after exporting.
    fn the_store_passes_to_the_successor_without_gaps_or_repeats() {
        let dir = store_dir("handoff");
        let (old, old_stats) = channel(64, 100, 0, RecorderOpts::default(), with_store(&dir));
        ask(&old, "before1.example", Action::Resolved, true);
        ask(&old, "before2.example", Action::Resolved, true);
        let (new, new_stats) = channel(64, 2, 0, RecorderOpts::default(), PersistOpts::default());
        new_stats.hold_for_store();
        for name in ["during1.example", "during2.example", "during3.example"] {
            ask(&new, name, Action::Resolved, true);
        }

        let carried = old.export_state().unwrap();
        // Numbered like the successor's first record, so the store must not take it.
        ask(&old, "late.example", Action::Resolved, true);
        old.save_now().unwrap();
        old_stats
            .reconfigure_persist(PersistOpts::default())
            .unwrap();
        drop((old, old_stats));
        new.merge_state(&carried).unwrap();
        new_stats.reconfigure_persist(with_store(&dir)).unwrap();
        ask(&new, "after.example", Action::Resolved, true);
        new.save_now().unwrap();
        assert_eq!(
            stored(&new_stats),
            names_from(
                1,
                &[
                    "before1.example",
                    "before2.example",
                    "during1.example",
                    "during2.example",
                    "during3.example",
                    "after.example"
                ]
            )
        );
        drop((new, new_stats));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// An unusable store is an error only when its directory was set explicitly.
    fn an_unusable_store_fails_only_when_required() {
        let dir = store_dir("unusable");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("querylog"), b"not a directory").unwrap();
        let mut opts = with_store(&dir);

        let (_recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), opts.clone());
        assert!(
            stats.flush_persisted().is_err(),
            "지정한 저장소를 열지 못했는데 시작 점검이 통과했다"
        );
        let (_other, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        assert!(stats.reconfigure_persist(opts.clone()).is_err());
        assert!(stats.persist_opts().querylog_store.is_none());
        opts.querylog_store.as_mut().unwrap().optional = true;
        stats.reconfigure_persist(opts).unwrap();
        stats.flush_persisted().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Everything a new subscription replays.
    fn replayed(subscription: &mut QuerySubscription) -> Vec<QueryEvent> {
        let mut events = Vec::new();
        while subscription.replaying() {
            events.extend(
                subscription
                    .read(Duration::ZERO)
                    .expect("재생하다 뒤처졌다"),
            );
        }
        events
    }

    fn push_event(recent: &mut RecentLog, event: QueryEvent) {
        let mut encoded = Vec::new();
        event.to_record(&mut encoded);
        recent.push(event.id, &encoded, 1);
    }

    fn history_queries(recorder: &Recorder) -> u64 {
        let (_, points) = recorder.metrics().history(3_600, 60);
        points.iter().map(|point| point.queries).sum()
    }

    #[test]
    /// The successor's totals, top lists, graph and query log go on from the predecessor's: nothing
    /// counted twice, nothing lost, the predecessor's log IDs kept and its own numbered after them.
    fn a_successor_goes_on_counting_from_the_predecessor_state() {
        let (old, _) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        ask(&old, "a1.example", Action::Resolved, true);
        ask(&old, "a2.example", Action::Blocked, true);
        ask(&old, "a3.example", Action::Resolved, true);
        ask(&old, "s1.example", Action::Resolved, false);
        ask(&old, "s2.example", Action::Resolved, false);
        // Exported at once: what is still queued is counted first.
        let state = old.export_state().unwrap();

        let (new, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        ask(&new, "b1.example", Action::Resolved, true);
        ask(&new, "a1.example", Action::Resolved, true);
        new.merge_state(&state).unwrap();

        let snapshot = new.metrics().snapshot();
        assert_eq!(snapshot.total, 7);
        assert_eq!(snapshot.blocked, 1);
        assert_eq!(snapshot.resolved, 6);
        let udp = snapshot
            .by_transport
            .iter()
            .find(|(name, _)| *name == Transport::Do53Udp.name())
            .unwrap();
        assert_eq!(udp.1, 7);
        let top = stats.top(10);
        assert_eq!(top.domains[0], ("a1.example.".to_string(), 2));
        assert_eq!(top.blocked, [("a2.example.".to_string(), 1)]);
        assert_eq!(top.clients, [("192.0.2.1".to_string(), 7)]);

        let names = |list: &[&str]| -> Vec<(u64, String)> {
            list.iter()
                .enumerate()
                .map(|(index, name)| (index as u64 + 1, format!("{name}.")))
                .collect()
        };
        assert_eq!(
            logged_names(&stats),
            names(&[
                "a1.example",
                "a2.example",
                "a3.example",
                "b1.example",
                "a1.example"
            ])
        );
        ask(&new, "b2.example", Action::Resolved, true);
        for _ in 0..200 {
            if stats.recent(10).len() == 6 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            logged_names(&stats).last(),
            Some(&(6, "b2.example.".to_string()))
        );

        assert_eq!(
            history_queries(&new),
            8,
            "the graph lost or doubled queries"
        );
        std::thread::sleep(Duration::from_millis(1_100));
        assert_eq!(
            history_queries(&new),
            8,
            "the merged totals showed up as a spike"
        );
    }

    #[test]
    /// A predecessor that ended without handing over its state still saved it; the successor adds
    /// those files instead.
    fn a_successor_adds_the_saved_state_when_none_was_handed_over() {
        let dir = std::env::temp_dir().join(format!(
            "onetdns-carried-saved-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let saved = PersistOpts {
            querylog_file: Some(dir.join("querylog.jsonl")),
            stats_file: Some(dir.join("stats.json")),
            flush_secs: 3_600,
            querylog_store: None,
        };
        let (old, old_stats) = channel(64, 100, 0, RecorderOpts::default(), saved.clone());
        ask(&old, "a1.example", Action::Resolved, true);
        ask(&old, "a2.example", Action::Blocked, true);
        // Turning persistence off saves the last state, as a predecessor does when it lets go.
        old.export_state().unwrap();
        old_stats
            .reconfigure_persist(PersistOpts::default())
            .unwrap();

        let (new, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        ask(&new, "b1.example", Action::Resolved, true);
        new.merge_saved(&saved).unwrap();

        assert_eq!(new.metrics().snapshot().total, 3);
        assert_eq!(
            logged_names(&stats),
            [
                (1, "a1.example.".to_string()),
                (2, "a2.example.".to_string()),
                (3, "b1.example.".to_string())
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn shards_stay_small_and_apart() {
        assert_eq!(
            std::mem::align_of::<Shard>(),
            128,
            "샤드가 캐시 라인을 나눠 쓴다"
        );
        let mut encoded = Vec::new();
        let name = Name::from_str("a-rather-long-label.example.com").unwrap();
        record::encode(
            &mut encoded,
            &Entry {
                ts_us: 0,
                latency_us: 0,
                transport: Transport::Do53Udp,
                action: Action::Resolved,
                client: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                qname: Some(name.as_uncompressed_wire()),
                qtype: Some(RecordType::A),
                stat: true,
                diag: &EventDiag::default(),
            },
        );
        assert_eq!(
            encoded.len(),
            record::HEADER_LEN + name.as_uncompressed_wire().len(),
            "통계 전용 레코드에 헤더와 이름 말고 다른 것이 붙었다"
        );
    }

    #[test]
    /// A full shard drops the record; the totals still count it.
    fn a_full_shard_drops_records_but_not_totals() {
        let record = vec![0u8; 1000];
        let mut state = ShardState::default();
        assert_eq!(
            state.push(&record, Transport::Do53Udp, Action::Resolved, true, true),
            Ok(true),
            "빈 샤드에 들어간 첫 레코드는 수집기를 깨워야 한다"
        );
        assert_eq!(
            state.push(&record, Transport::Do53Udp, Action::Resolved, false, true),
            Ok(false)
        );
        let mut accepted = 2;
        while state
            .push(&record, Transport::Do53Udp, Action::Resolved, true, true)
            .is_ok()
        {
            accepted += 1;
        }
        assert_eq!(accepted - 1, SHARD_LOG_CAP / record.len());
        assert_eq!(state.log_count as usize, accepted - 1);
        assert!(state.log.len() <= SHARD_LOG_CAP);
        assert_eq!(
            state.counters.total,
            accepted as u64 + 1,
            "버린 레코드도 세야 한다"
        );
        assert_eq!(
            state.push(&record, Transport::Do53Udp, Action::Resolved, true, false),
            Err(2),
            "샤드가 버린 수를 세지 않는다"
        );
        assert_eq!(
            state.counters.total,
            accepted as u64 + 1,
            "통계 대상이 아니면 세지 않는다"
        );
        assert_eq!(state.dropped, [2, 0]);
    }

    #[test]
    /// A record held back during a round wakes the collector when the round ends, not before.
    fn a_held_wakeup_is_sent_on_release() {
        let (recorder, stats) =
            channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        let deadline = Instant::now() + Duration::from_secs(2);
        while !recorder.collector_idle.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            recorder.collector_idle.load(Ordering::Acquire),
            "수집기가 쉬지 않는다"
        );
        let name = Name::from_str("held.example.").unwrap();
        recorder.hold_log();
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
        assert_eq!(
            recorder.metrics().snapshot().total,
            1,
            "계수는 기다리지 않는다"
        );
        assert!(WAKE_HELD.get(), "깨우기를 미뤄 두지 않았다");
        recorder.release_log();
        assert!(!WAKE_HELD.get());
        let deadline = Instant::now() + Duration::from_secs(2);
        while stats.recent(4).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(stats.recent(4).len(), 1);
    }

    #[test]
    /// What the records carry reaches the query log, and the client is masked before it is kept.
    fn records_reach_the_log_with_their_fields() {
        let (recorder, stats) = channel(
            64,
            100,
            0,
            RecorderOpts {
                anonymize: Some(AnonymizePrefixes { v4: 24, v6: 48 }),
                ..RecorderOpts::default()
            },
            PersistOpts::default(),
        );
        let name = Name::from_str("Fields.Example.").unwrap();
        recorder.record_detailed(
            Transport::DoH,
            Action::Blocked,
            "192.0.2.77".parse().unwrap(),
            QueryName::Wire(name.as_uncompressed_wire()),
            Some(RecordType::AAAA),
            true,
            true,
            EventDiag {
                rcode: Rcode::Code(3),
                reason: "FILTER_BLOCKED",
                rule: "||fields.example^",
                list: "ads",
                ..Default::default()
            },
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while stats.recent(4).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let event = stats.recent(4).remove(0);
        assert_eq!(event.client.to_string(), "192.0.2.0");
        assert_eq!(event.name.unwrap().to_string(), "Fields.Example.");
        assert_eq!(event.qtype, "AAAA");
        assert_eq!(event.transport, Transport::DoH.name());
        assert_eq!(event.action, "blocked");
        assert_eq!(event.rcode, "NXDOMAIN");
        assert_eq!(event.rule, "||fields.example^");
        assert_eq!(event.list, "ads");
        let top = stats.top(4);
        assert_eq!(top.blocked, [("fields.example.".to_string(), 1)]);
        assert_eq!(top.clients, [("192.0.2.0".to_string(), 1)]);
    }

    #[test]
    #[ignore = "마이크로벤치: cargo test -p onetdns-control --release bench_record_path -- --ignored --nocapture"]
    /// What one record call costs a worker while the collector keeps up, alone and with others on
    /// their own shards, and what the collector spends on each record it takes.
    fn bench_record_path() {
        const ROUNDS: usize = 200;
        // Well inside a shard's cap, so the rounds measure the push and not the drop.
        const PER_ROUND: usize = 2_000;
        let name = Name::from_str("bench.example.com").unwrap();
        let answers: Vec<onetdns_proto::Record> = (1..=2)
            .map(|i| {
                onetdns_proto::Record::new(
                    name.clone(),
                    60,
                    onetdns_proto::RData::A(Ipv4Addr::new(192, 0, 2, i)),
                )
            })
            .collect();
        let diag = || EventDiag {
            rcode: Rcode::Code(0),
            answers: crate::querylog::Answers::Records(&answers),
            upstream: "192.0.2.53:53",
            flags: flag::RD | flag::EDNS,
            ..Default::default()
        };
        let call = |recorder: &Recorder, i: usize| {
            recorder.record_detailed(
                Transport::Do53Udp,
                Action::Resolved,
                IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8)),
                QueryName::Wire(name.as_uncompressed_wire()),
                Some(RecordType::A),
                true,
                true,
                diag(),
            );
        };
        for threads in [1, 4] {
            for querylog in [false, true] {
                let (recorder, _stats) = channel(
                    64,
                    200,
                    0,
                    RecorderOpts {
                        querylog,
                        ..RecorderOpts::default()
                    },
                    PersistOpts::default(),
                );
                let busy_ns = AtomicU64::new(0);
                std::thread::scope(|scope| {
                    for _ in 0..threads {
                        scope.spawn(|| {
                            let shard = recorder.metrics().shard();
                            for _ in 0..ROUNDS {
                                let started = Instant::now();
                                for i in 0..PER_ROUND {
                                    call(&recorder, i);
                                }
                                busy_ns.fetch_add(
                                    started.elapsed().as_nanos() as u64,
                                    Ordering::Relaxed,
                                );
                                // Untimed: the collector empties the shard before the next round.
                                while {
                                    let state = shard.state.lock_recover();
                                    !state.log.is_empty() || !state.stat.is_empty()
                                } {
                                    std::thread::yield_now();
                                }
                            }
                        });
                    }
                });
                let calls = (threads * ROUNDS * PER_ROUND) as f64;
                let snapshot = recorder.metrics().snapshot();
                eprintln!(
                    "record call: threads={threads} querylog={querylog} {:.0}ns, dropped log={} stat={}",
                    busy_ns.load(Ordering::Relaxed) as f64 / calls,
                    snapshot.dropped_log_events,
                    snapshot.dropped_stat_events
                );
            }
        }

        // `live` adds a subscriber reading every record on its own thread.
        for (querylog, live) in [(false, false), (true, false), (true, true)] {
            let metrics = Arc::new(Metrics::default());
            let top = Mutex::new(TopCounters::default());
            let recent = Arc::new(Mutex::new(RecentLog::default()));
            let arrived = Arc::new(Condvar::new());
            let mut subscriber = QuerySubscription {
                recent: recent.clone(),
                arrived: arrived.clone(),
                metrics: metrics.clone(),
                next_id: 1,
                live_from: 1,
                replay_gap: false,
                closed: false,
                copied: CopiedRecords::default(),
            };
            // The next ID the subscriber reads; 0 once it fell behind.
            let read_to = AtomicU64::new(1);
            let stop = AtomicBool::new(false);
            let disk = Mutex::new(None);
            let anonymize = AnonymizeState::new(Some(AnonymizePrefixes { v4: 24, v6: 56 }));
            let retention_ms = AtomicU64::new(0);
            let log_cap = AtomicUsize::new(2 * PER_ROUND);
            let collect = Collect {
                metrics: &metrics,
                top: &top,
                recent: &recent,
                arrived: &arrived,
                disk: &disk,
                anonymize: &anonymize,
                retention_ms: &retention_ms,
                log_cap: &log_cap,
            };
            let mut spare = (Vec::new(), Vec::new());
            let mut encoded = Vec::new();
            let bare = EventDiag::default();
            let full = diag();
            let mut spent = Duration::ZERO;
            std::thread::scope(|scope| {
                if live {
                    scope.spawn(|| {
                        while !stop.load(Ordering::Relaxed) {
                            let Some(events) = subscriber.read(Duration::from_millis(10)) else {
                                read_to.store(0, Ordering::Release);
                                return;
                            };
                            events.for_each(|event| drop(std::hint::black_box(event)));
                            read_to.store(subscriber.next_id, Ordering::Release);
                        }
                    });
                }
                for round in 0..ROUNDS {
                    {
                        let mut state = metrics.shards.0[0].state.lock_recover();
                        for i in 0..PER_ROUND {
                            encoded.clear();
                            record::encode(
                                &mut encoded,
                                &Entry {
                                    ts_us: 1,
                                    latency_us: 1,
                                    transport: Transport::Do53Udp,
                                    action: Action::Resolved,
                                    client: IpAddr::V4(Ipv4Addr::new(
                                        10,
                                        0,
                                        (i >> 8) as u8,
                                        i as u8,
                                    )),
                                    qname: Some(name.as_uncompressed_wire()),
                                    qtype: Some(RecordType::A),
                                    stat: true,
                                    diag: if querylog { &full } else { &bare },
                                },
                            );
                            state
                                .push(
                                    &encoded,
                                    Transport::Do53Udp,
                                    Action::Resolved,
                                    querylog,
                                    true,
                                )
                                .expect("한 라운드가 샤드에 다 들어가야 한다");
                        }
                    }
                    let started = Instant::now();
                    assert!(collect.drain(&mut spare));
                    spent += started.elapsed();
                    // Untimed: the subscriber reads the round before the next one comes.
                    let next = (PER_ROUND * (round + 1) + 1) as u64;
                    while live && (1..next).contains(&read_to.load(Ordering::Acquire)) {
                        std::thread::yield_now();
                    }
                }
                stop.store(true, Ordering::Relaxed);
            });
            eprintln!(
                "collector: querylog={querylog} live={live} {:.0}ns per record{}",
                spent.as_nanos() as f64 / (ROUNDS * PER_ROUND) as f64,
                if read_to.load(Ordering::Relaxed) == 0 {
                    ", subscriber fell behind"
                } else {
                    ""
                }
            );
        }
    }
    #[test]
    #[ignore = "마이크로벤치: cargo test -p onetdns-control --release bench_stat_top_batch_lock -- --ignored --nocapture"]
    /// Top-list lock per event versus per slot batch.
    fn bench_stat_top_batch_lock() {
        const BATCHES: usize = 128;
        const PER_BATCH: usize = 4096;
        let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let name = Name::from_str("stat.example.").unwrap();

        let per_event = || {
            let top = Arc::new(Mutex::new(TopCounters::default()));
            let started = Instant::now();
            for _ in 0..BATCHES {
                for _ in 0..PER_BATCH {
                    process_stat_values(&client, Some(&name), false, &top);
                }
            }
            std::hint::black_box(top);
            started.elapsed()
        };
        let batched = || {
            let top = Mutex::new(TopCounters::default());
            let started = Instant::now();
            for _ in 0..BATCHES {
                let mut top = top.lock_recover();
                for _ in 0..PER_BATCH {
                    process_stat_values_locked(
                        &client,
                        Some(name.as_uncompressed_wire()),
                        false,
                        &mut top,
                    );
                }
            }
            std::hint::black_box(top);
            started.elapsed()
        };

        let mut old = [Duration::ZERO; 6];
        let mut new = [Duration::ZERO; 6];
        for index in 0..6 {
            if index % 2 == 0 {
                old[index] = per_event();
                new[index] = batched();
            } else {
                new[index] = batched();
                old[index] = per_event();
            }
        }
        old.sort_unstable();
        new.sort_unstable();
        let events = (BATCHES * PER_BATCH) as f64;
        let old_ns = old[old.len() / 2].as_nanos() as f64 / events;
        let new_ns = new[new.len() / 2].as_nanos() as f64 / events;
        eprintln!(
            "stat top lock: per_event={old_ns:.2}ns/event batched={new_ns:.2}ns/event speedup={:.2}x",
            old_ns / new_ns
        );
    }

    #[test]
    fn last_recorder_drop_drains_events_and_joins_metrics_threads() {
        let querylog = std::env::temp_dir().join(format!(
            "onetdns-metrics-drain-{}-{}.jsonl",
            std::process::id(),
            now_ms()
        ));
        let (recorder, stats) = channel(
            8,
            8,
            60,
            RecorderOpts::default(),
            PersistOpts {
                querylog_file: Some(querylog.clone()),
                flush_secs: 3_600,
                ..PersistOpts::default()
            },
        );
        let runtime = Arc::downgrade(&recorder._runtime);
        let name = Name::from_str("drain.example").unwrap();
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
        let clone = recorder.clone();
        drop(recorder);
        assert!(runtime.upgrade().is_some());

        let started = Instant::now();
        drop(clone);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(runtime.upgrade().is_none());
        assert_eq!(
            stats.recent(1)[0].name.as_ref().map(Name::to_string),
            Some("drain.example.".to_string())
        );
        let persisted = std::fs::read_to_string(&querylog).unwrap();
        assert!(persisted.contains("drain.example."));
        std::fs::remove_file(querylog).unwrap();
    }

    #[test]
    /// Headless deployments have neither a management listener nor files, so nothing collected here
    /// can be read.
    fn nothing_is_collected_when_nobody_can_read_it() {
        let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
        let name = Name::from_str("unread.example").unwrap();
        let hit = || {
            recorder.record(
                Transport::Do53Udp,
                Action::Resolved,
                "127.0.0.1".parse().unwrap(),
                Some(&name),
                Some(RecordType::A),
                true,
                true,
            );
            let deadline = Instant::now() + Duration::from_millis(500);
            while stats.recent(8).is_empty() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        recorder.set_collecting(false);
        hit();
        assert_eq!(
            recorder.metrics().snapshot().total,
            0,
            "볼 곳이 없는데 누적 통계를 셌습니다"
        );
        assert!(
            stats.recent(8).is_empty(),
            "볼 곳이 없는데 질의 기록을 남겼습니다"
        );

        // Control: once there is a reader, the same calls must be recorded. Without this, the
        // assertion above would pass even with a completely broken recorder.
        recorder.set_collecting(true);
        hit();
        assert_eq!(
            recorder.metrics().snapshot().total,
            1,
            "볼 곳이 있는데 누적 통계를 세지 않았습니다"
        );
        assert_eq!(
            stats.recent(8).len(),
            1,
            "볼 곳이 있는데 질의 기록을 남기지 않았습니다"
        );
    }

    #[test]
    fn reconfigure_preserves_accumulated_metrics() {
        let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
        let name = Name::from_str("keep.example").unwrap();
        for _ in 0..3 {
            recorder.record(
                Transport::Do53Udp,
                Action::Resolved,
                "127.0.0.1".parse().unwrap(),
                Some(&name),
                Some(RecordType::A),
                true,
                true,
            );
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while stats.recent(8).len() < 3 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(recorder.metrics().snapshot().total, 3);
        assert_eq!(stats.recent(8).len(), 3);

        recorder.reconfigure(
            false,
            Some(AnonymizePrefixes { v4: 24, v6: 48 }),
            vec!["x".into()],
            16,
            120,
            600,
        );

        assert_eq!(
            recorder.metrics().snapshot().total,
            3,
            "reconfigure 후 누적 통계 보존"
        );
        assert_eq!(stats.recent(8).len(), 3, "reconfigure 후 질의 로그 보존");
    }

    #[test]
    fn reconfigure_trims_recent_log_immediately() {
        let (recorder, stats) = channel(8, 8, 0, RecorderOpts::default(), PersistOpts::default());
        {
            let mut recent = stats.recent.lock_recover();
            for index in 0..5u64 {
                push_event(
                    &mut recent,
                    QueryEvent {
                        id: index + 1,
                        ts_ms: now_ms(),
                        client: "127.0.0.1".parse().expect("테스트용 주소"),
                        name: Some(
                            Name::from_str(&format!("{index}.example.")).expect("테스트용 이름"),
                        ),
                        qtype: "A".into(),
                        transport: "do53-udp",
                        action: "resolved",
                        rcode: "NOERROR".into(),
                        reason: String::new(),
                        stage: String::new(),
                        detail: String::new(),
                        answers: String::new(),
                        upstream: String::new(),
                        rule: String::new(),
                        list: String::new(),
                        latency_us: 0,
                        flags: 0,
                        client_id: String::new(),
                        response_size: 0,
                        log: true,
                        stat: false,
                    },
                );
            }
        }
        recorder.reconfigure(true, None, Vec::new(), 2, 0, 0);
        let recent = stats.recent(8);
        assert_eq!(recent.len(), 2);
        assert_eq!(
            recent[0].name.as_ref().map(Name::to_string),
            Some("4.example.".to_string())
        );
        assert_eq!(
            recent[1].name.as_ref().map(Name::to_string),
            Some("3.example.".to_string())
        );
    }

    #[test]
    fn persistence_warning_state_is_bounded_by_active_kinds() {
        let mut warnings = PersistWarnings::default();
        let now = Instant::now();
        for index in 0..64 {
            let path = PathBuf::from(format!("unwritable-{index}.json"));
            assert!(warnings.should_log(PersistKind::Stats, &path, "denied", now));
        }
        assert_eq!(
            warnings.retained_slots(),
            1,
            "과거 저장 경로가 프로세스 수명 동안 계속 쌓이면 안 됩니다"
        );

        let path = Path::new("unwritable-63.json");
        assert!(!warnings.should_log(PersistKind::Stats, path, "denied", now));
        assert!(warnings.should_log(PersistKind::Stats, path, "read-only", now));
        assert!(!warnings.should_log(
            PersistKind::Stats,
            path,
            "read-only",
            now + Duration::from_secs(59)
        ));
        assert!(warnings.should_log(
            PersistKind::Stats,
            path,
            "read-only",
            now + Duration::from_secs(60)
        ));

        assert!(warnings.should_log(
            PersistKind::Querylog,
            Path::new("queries.jsonl"),
            "denied",
            now
        ));
        assert_eq!(warnings.retained_slots(), 2);
        warnings.clear(PersistKind::Stats);
        assert_eq!(warnings.retained_slots(), 1);
        warnings.clear(PersistKind::Querylog);
        assert_eq!(warnings.retained_slots(), 0);
    }

    #[test]
    fn persistence_paths_can_change_without_resetting_stats() {
        let suffix = format!("{}-{}", std::process::id(), now_ms());
        let querylog =
            std::env::temp_dir().join(format!("onetdns-metrics-reconfigure-{suffix}.jsonl"));
        let stats_file =
            std::env::temp_dir().join(format!("onetdns-stats-reconfigure-{suffix}.json"));
        let (recorder, stats) = channel(8, 8, 60, RecorderOpts::default(), PersistOpts::default());
        let name = Name::from_str("persist-switch.example").unwrap();
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while stats.recent(1).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }

        stats
            .reconfigure_persist(PersistOpts {
                querylog_file: Some(querylog.clone()),
                stats_file: Some(stats_file.clone()),
                flush_secs: 30,
                querylog_store: None,
            })
            .unwrap();

        assert_eq!(recorder.metrics().snapshot().total, 1);
        assert!(std::fs::read_to_string(&querylog)
            .unwrap()
            .contains("persist-switch.example."));
        assert!(std::fs::read_to_string(&stats_file)
            .unwrap()
            .contains("\"total\":\"1\""));
        drop(stats);
        drop(recorder);
        let _ = std::fs::remove_file(querylog);
        let _ = std::fs::remove_file(stats_file);
    }

    #[test]
    fn disabling_persistence_flushes_the_previous_files() {
        let suffix = format!("{}-{}", std::process::id(), now_ms());
        let querylog =
            std::env::temp_dir().join(format!("onetdns-metrics-disable-persist-{suffix}.jsonl"));
        let stats_file =
            std::env::temp_dir().join(format!("onetdns-stats-disable-persist-{suffix}.json"));
        let (recorder, stats) = channel(
            8,
            8,
            60,
            RecorderOpts::default(),
            PersistOpts {
                querylog_file: Some(querylog.clone()),
                stats_file: Some(stats_file.clone()),
                flush_secs: 3_600,
                querylog_store: None,
            },
        );
        let name = Name::from_str("persist-disable.example").unwrap();
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while stats.recent(1).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }

        stats.reconfigure_persist(PersistOpts::default()).unwrap();

        assert!(std::fs::read_to_string(&querylog)
            .unwrap()
            .contains("persist-disable.example."));
        assert!(std::fs::read_to_string(&stats_file)
            .unwrap()
            .contains("\"total\":\"1\""));
        drop(stats);
        drop(recorder);
        let _ = std::fs::remove_file(querylog);
        let _ = std::fs::remove_file(stats_file);
    }

    #[test]
    /// Clearing only one would bring them back at restart.
    fn clear_recent_keeps_memory_when_persistent_clear_fails() {
        let suffix = format!("{}-{}", std::process::id(), now_ms());
        let querylog =
            std::env::temp_dir().join(format!("onetdns-querylog-clear-failure-{suffix}.jsonl"));
        let (recorder, stats) = channel(
            8,
            8,
            60,
            RecorderOpts::default(),
            PersistOpts {
                querylog_file: Some(querylog.clone()),
                stats_file: None,
                flush_secs: 3_600,
                querylog_store: None,
            },
        );
        let name = Name::from_str("clear-failure.example").unwrap();
        recorder.record(
            Transport::Do53Udp,
            Action::Resolved,
            "127.0.0.1".parse().unwrap(),
            Some(&name),
            Some(RecordType::A),
            true,
            true,
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while stats.recent(1).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(stats.recent(8).len(), 1);

        let _ = std::fs::remove_file(&querylog);
        std::fs::create_dir(&querylog).unwrap();
        assert!(stats.clear_recent().is_err());
        assert_eq!(
            stats.recent(8).len(),
            1,
            "영속 파일을 비우지 못하면 메모리 기록도 유지해야 합니다"
        );

        drop(stats);
        drop(recorder);
        let _ = std::fs::remove_dir(querylog);
    }

    #[test]
    fn anonymizing_keeps_the_configured_leading_bits() {
        let mask = |v4, v6, ip: &str| {
            AnonymizePrefixes { v4, v6 }
                .mask(ip.parse().unwrap())
                .to_string()
        };
        assert_eq!(mask(24, 48, "203.0.113.45"), "203.0.113.0");
        assert_eq!(mask(16, 48, "203.0.113.45"), "203.0.0.0");
        assert_eq!(mask(24, 48, "2001:db8:1:2:3:4:5:6"), "2001:db8:1::");
        assert_eq!(mask(24, 64, "2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(mask(24, 48, "::ffff:203.0.113.45"), "203.0.113.0");
        assert_eq!(mask(0, 0, "203.0.113.45"), "0.0.0.0");
        for setting in [
            None,
            Some(AnonymizePrefixes { v4: 0, v6: 0 }),
            Some(AnonymizePrefixes { v4: 31, v6: 64 }),
        ] {
            assert_eq!(AnonymizeState::new(setting).load(), setting);
        }
    }

    #[test]
    /// Turning anonymization on masks what was recorded before as well as what comes after.
    fn anonymizing_masks_recorded_clients_too() {
        let (recorder, stats) =
            channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        ask(&recorder, "before.example", Action::Resolved, true);
        ask(&recorder, "stat-only.example", Action::Resolved, false);
        recorder.reconfigure(
            true,
            Some(AnonymizePrefixes { v4: 16, v6: 48 }),
            vec![],
            100,
            0,
            0,
        );
        ask(&recorder, "after.example", Action::Resolved, true);
        // Answered after the collector has handled everything sent before.
        recorder.export_state().unwrap();
        let clients: Vec<String> = stats
            .recent
            .lock_recover()
            .iter()
            .map(|(_, record)| record.client().to_string())
            .collect();
        assert_eq!(clients, ["192.0.0.0", "192.0.0.0"]);
        assert_eq!(stats.top(10).clients, [("192.0.0.0".to_string(), 3)]);
    }

    #[test]
    /// What is still queued when the process stops reaches the files without waiting for the period.
    fn save_now_writes_what_is_still_queued() {
        let dir = std::env::temp_dir().join(format!(
            "onetdns-save-now-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let persist = PersistOpts {
            querylog_file: Some(dir.join("querylog.jsonl")),
            stats_file: Some(dir.join("stats.json")),
            flush_secs: 3_600,
            querylog_store: None,
        };
        let (recorder, stats) = channel(64, 100, 0, RecorderOpts::default(), persist);
        ask(&recorder, "logged.example", Action::Resolved, true);
        ask(&recorder, "counted.example", Action::Blocked, false);
        recorder.save_now().unwrap();

        let log = std::fs::read_to_string(dir.join("querylog.jsonl")).unwrap();
        assert_eq!(
            log.lines().count(),
            1,
            "큐에 있던 질의 로그가 파일에 없다: {log}"
        );
        let saved = std::fs::read_to_string(dir.join("stats.json")).unwrap();
        assert!(
            saved.contains("\"total\":\"2\""),
            "총계가 저장되지 않았다: {saved}"
        );
        assert!(
            saved.contains("counted.example"),
            "슬롯에 남은 통계 이벤트가 상위 목록에 저장되지 않았다: {saved}"
        );
        // The last recorder saves once more as it stops, recreating the directory.
        drop((recorder, stats));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    /// Started with anonymization on, the recorder masks what it loads from files and what a
    /// predecessor hands over, and rewrites the files.
    fn an_anonymizing_recorder_masks_loaded_and_carried_clients() {
        let dir = std::env::temp_dir().join(format!(
            "onetdns-anonymize-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let persist = PersistOpts {
            querylog_file: Some(dir.join("querylog.jsonl")),
            stats_file: Some(dir.join("stats.json")),
            flush_secs: 3_600,
            querylog_store: None,
        };
        let (old, old_stats) = channel(64, 100, 0, RecorderOpts::default(), persist.clone());
        ask(&old, "saved.example", Action::Resolved, true);
        let carried = old.export_state().unwrap();
        old_stats.flush_persisted().unwrap();
        drop((old, old_stats));

        let opts = RecorderOpts {
            anonymize: Some(AnonymizePrefixes { v4: 24, v6: 48 }),
            ..RecorderOpts::default()
        };
        let (new, stats) = channel(64, 100, 0, opts, persist.clone());
        new.merge_state(&carried).unwrap();
        for (_, record) in stats.recent.lock_recover().iter() {
            assert_eq!(record.client().to_string(), "192.0.2.0");
        }
        assert_eq!(stats.top(10).clients, [("192.0.2.0".to_string(), 2)]);
        for file in [&persist.querylog_file, &persist.stats_file] {
            let text = std::fs::read_to_string(file.as_ref().unwrap()).unwrap();
            assert!(!text.contains("192.0.2.1"), "{text}");
            assert!(text.contains("192.0.2.0"), "{text}");
        }
        drop((new, stats));
        let _ = std::fs::remove_dir_all(&dir);
    }

    impl TopKey for String {
        type Lookup = str;

        fn owned(key: &str) -> Option<Self> {
            Some(key.to_owned())
        }
    }

    #[test]
    /// Once at the cap, a new name is admitted only every few misses. A frequent name misses
    /// repeatedly and soon gets in; a one-off name does not churn the map.
    fn bump_evicts_least_count_when_full() {
        let mut map = std::collections::HashMap::new();
        for i in 0..TOP_CAP {
            map.insert(format!("k{i}"), 5);
        }

        map.insert("k0".to_string(), 1);
        assert_eq!(map.len(), TOP_CAP);

        let mut heap = CounterHeap::new();
        let mut misses = 0u64;
        let newcomer = "newcomer".to_string();
        for _ in 0..ADMIT_EVERY_MISSES {
            bump(&mut map, &mut heap, &mut misses, &newcomer);
        }
        assert_eq!(map.len(), TOP_CAP, "상한을 넘어 자라면 안 됩니다");
        assert!(map.contains_key("newcomer"));
        assert_eq!(map.get("newcomer"), Some(&2));
        assert!(!map.contains_key("k0"));
    }

    #[test]
    /// A resolver nearly always sees more distinct names than the cap. Churning the map and heap on
    /// every miss would cost that on every query, and the top lists would only push each other out.
    fn one_off_names_do_not_churn_the_map() {
        let mut map = std::collections::HashMap::new();
        for i in 0..TOP_CAP {
            map.insert(format!("k{i}"), 5);
        }
        let mut heap = CounterHeap::new();
        let mut misses = 0u64;

        let rounds = ADMIT_EVERY_MISSES as usize * 8;
        for i in 0..rounds {
            bump(&mut map, &mut heap, &mut misses, &format!("once-{i}"));
        }

        let admitted = (0..rounds)
            .filter(|i| map.contains_key(&format!("once-{i}")))
            .count();
        assert_eq!(map.len(), TOP_CAP);
        assert_eq!(
            admitted, 8,
            "한 번만 온 이름이 {admitted}개나 들어왔습니다. 문이 좁혀지지 않았습니다"
        );
    }

    #[test]
    /// Values that only go into the query log are not built while it is off; if that optimization
    /// emptied the stats too, the top lists would be empty. With it on, the values must actually be
    /// carried.
    fn querylog_off_still_counts_stats_and_on_carries_detail() {
        let name = Name::from_str("gated.example.").unwrap();
        let shot = |querylog: bool| {
            let (recorder, stats) = channel(
                64,
                100,
                0,
                RecorderOpts {
                    querylog,
                    ..RecorderOpts::default()
                },
                PersistOpts::default(),
            );
            recorder.record(
                Transport::Do53Udp,
                Action::Resolved,
                "127.0.0.1".parse().unwrap(),
                Some(&name),
                Some(RecordType::A),
                true,
                true,
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            while recorder.metrics().snapshot().total == 0 && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            let mut top = stats.top(4);
            let mut seen = stats.recent(4);
            for _ in 0..100 {
                if !top.domains.is_empty() && (!querylog || !seen.is_empty()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
                top = stats.top(4);
                seen = stats.recent(4);
            }
            (top, seen)
        };

        let (top_off, seen_off) = shot(false);
        assert!(
            top_off.domains.iter().any(|(d, _)| d == "gated.example."),
            "기록을 꺼도 상위 이름 집계는 남아야 합니다"
        );
        assert!(
            seen_off.is_empty(),
            "기록이 꺼졌으면 질의 로그는 비어야 합니다"
        );

        let (top_on, seen_on) = shot(true);
        assert!(
            top_on.domains.iter().any(|(d, _)| d == "gated.example."),
            "기록을 켜도 집계는 그대로여야 합니다"
        );
        assert_eq!(seen_on.len(), 1, "기록이 켜졌으면 항목이 남아야 합니다");
        assert_eq!(seen_on[0].rcode, "NOERROR", "응답 코드가 실려야 합니다");
        assert_eq!(seen_on[0].qtype, "A", "질의 종류가 실려야 합니다");
    }

    #[test]
    /// Without eviction, maintaining it is waste.
    fn bump_leaves_heap_untouched_below_capacity() {
        let mut map: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        let mut heap = CounterHeap::new();
        let mut misses = 0u64;
        for i in 0..64 {
            for _ in 0..3 {
                bump(&mut map, &mut heap, &mut misses, &format!("name-{i}"));
            }
        }
        assert_eq!(map.len(), 64);
        assert_eq!(map.get("name-0"), Some(&3), "횟수는 그대로 세어야 합니다");
        assert!(heap.is_empty(), "상한 아래에서는 힙을 만들지 않아야 합니다");
    }

    #[test]
    fn bump_builds_heap_only_when_eviction_is_admitted() {
        let mut map: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        let mut heap = CounterHeap::new();
        let mut misses = 0u64;
        for i in 0..TOP_CAP {
            bump(&mut map, &mut heap, &mut misses, &format!("k{i}"));
        }
        assert_eq!(map.len(), TOP_CAP);
        assert!(
            heap.is_empty(),
            "축출할 새 이름이 없는데 힙을 미리 만들면 안 됩니다"
        );
        assert_eq!(heap.capacity(), 0, "빈 힙 버퍼도 미리 잡지 않아야 합니다");

        bump(&mut map, &mut heap, &mut misses, "k0");
        assert!(heap.is_empty(), "기존 이름 hit도 힙이 필요하지 않습니다");

        for _ in 1..ADMIT_EVERY_MISSES {
            bump(&mut map, &mut heap, &mut misses, "newcomer");
        }
        assert!(
            heap.is_empty(),
            "아직 허용되지 않은 miss가 힙을 만들면 안 됩니다"
        );
        assert_eq!(
            heap.capacity(),
            0,
            "거부된 miss도 힙 버퍼를 잡지 않아야 합니다"
        );
        bump(&mut map, &mut heap, &mut misses, "newcomer");
        assert_eq!(map.len(), TOP_CAP, "상한을 넘기지 않아야 합니다");
        assert!(map.contains_key("newcomer"), "새 이름이 들어가야 합니다");
        assert_eq!(heap.len(), TOP_CAP, "첫 축출 때 힙이 완성되어야 합니다");
    }

    #[test]
    /// Increments do not update the heap, so after reaching the cap, bumping counts makes every
    /// heap entry stale. If eviction did not rebuild the heap then, the new name would vanish
    /// silently.
    fn bump_admits_newcomer_even_when_heap_is_entirely_stale() {
        let mut map: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        let mut heap = CounterHeap::new();
        let mut misses = 0u64;
        for i in 0..TOP_CAP {
            bump(&mut map, &mut heap, &mut misses, &format!("k{i}"));
        }
        let first = "first-newcomer".to_string();
        for _ in 0..ADMIT_EVERY_MISSES {
            bump(&mut map, &mut heap, &mut misses, &first);
        }
        assert_eq!(heap.len(), TOP_CAP, "첫 축출이 힙을 만들어야 합니다");

        assert_eq!(map.len(), TOP_CAP);
        // Bump every key left after the first eviction once, so all heap counts go stale.
        let keys: Vec<_> = map.keys().cloned().collect();
        for key in keys {
            bump(&mut map, &mut heap, &mut misses, &key);
        }

        let newcomer = "second-newcomer".to_string();
        for _ in 0..ADMIT_EVERY_MISSES {
            bump(&mut map, &mut heap, &mut misses, &newcomer);
        }
        assert!(
            map.contains_key(&newcomer),
            "낡은 힙에서도 새 이름이 들어가야 합니다"
        );
        assert_eq!(map.len(), TOP_CAP, "상한을 넘기지 않아야 합니다");
    }

    #[test]
    fn bump_heap_remains_bounded_under_high_cardinality() {
        let mut map: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        let mut heap = CounterHeap::new();
        let mut misses = 0u64;
        for i in 0..TOP_CAP * 5 {
            bump(&mut map, &mut heap, &mut misses, &format!("unique-{i}"));
        }
        for _ in 0..TOP_CAP * 3 {
            bump(&mut map, &mut heap, &mut misses, "hot");
        }
        assert_eq!(map.len(), TOP_CAP);
        assert!(heap.len() <= TOP_CAP * 2);
        assert!(map.contains_key("hot"));
    }

    #[test]
    fn ignored_domain_suffix_match() {
        let matches = |name: &str, d: &str| {
            IgnoredNames::new(&[d.to_string()])
                .matches(Name::from_str(name).unwrap().as_uncompressed_wire())
        };
        assert!(matches("a.b.tracking.test.", "tracking.test"));
        assert!(matches("tracking.test", "tracking.test"));
        assert!(!matches("nottracking.test", "tracking.test"));
        assert!(
            matches("A.B.Tracking.TEST", " Tracking.Test. "),
            "목록 항목의 대소문자·끝점·여백은 미리 정규화되어 판정을 바꾸지 않아야 합니다"
        );
        assert!(matches(".", ""), "빈 항목은 루트와 일치해야 합니다");
        assert!(
            !matches("tracking.test", ""),
            "빈 항목은 루트에만 일치해야 합니다"
        );
    }

    #[test]
    fn top_domains_fold_case_variants_into_one_entry() {
        let (recorder, stats) =
            channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        for label in ["example.test", "EXAMPLE.test", "Example.Test"] {
            let name = Name::from_str(label).unwrap();
            recorder.record(
                Transport::Do53Udp,
                Action::Resolved,
                "127.0.0.1".parse().unwrap(),
                Some(&name),
                Some(RecordType::A),
                false,
                true,
            );
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut top = stats.top(8);
        while top.domains.iter().map(|(_, count)| count).sum::<u64>() < 3
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
            top = stats.top(8);
        }
        assert_eq!(
            top.domains,
            vec![("example.test.".to_string(), 3)],
            "대소문자만 다른 이름은 한 항목으로 모여야 합니다"
        );
    }

    #[test]
    fn blocked_action_reaches_the_blocked_top_list() {
        let (recorder, stats) =
            channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        let blocked = Name::from_str("ads.example").unwrap();
        let allowed = Name::from_str("ok.example").unwrap();
        for (name, action) in [(&blocked, Action::Blocked), (&allowed, Action::Resolved)] {
            recorder.record(
                Transport::Do53Udp,
                action,
                "127.0.0.1".parse().unwrap(),
                Some(name),
                Some(RecordType::A),
                false,
                true,
            );
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut top = stats.top(8);
        while top.domains.len() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
            top = stats.top(8);
        }
        assert_eq!(
            top.blocked,
            vec![("ads.example.".to_string(), 1)],
            "차단된 이름만 차단 목록에 들어가야 합니다"
        );
        assert_eq!(top.domains.len(), 2, "전체 목록에는 둘 다 들어가야 합니다");
    }

    #[test]
    /// With an empty ignore list, the lock is never taken.
    fn ignored_active_flag_gates_stat_counting() {
        let (rec, _stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
        let total = || rec.metrics().snapshot().total;
        let ignored = Name::from_str("ignored.test").unwrap();
        let other = Name::from_str("other.test").unwrap();
        let record = |name: &Name| {
            rec.record(
                Transport::Do53Udp,
                Action::Resolved,
                "1.2.3.4".parse().unwrap(),
                Some(name),
                Some(RecordType::A),
                true,
                true,
            );
        };

        record(&ignored);
        assert_eq!(total(), 1);

        rec.reconfigure(true, None, vec!["ignored.test".to_string()], 100, 0, 0);
        record(&ignored);
        assert_eq!(total(), 1, "무시 도메인은 카운트되지 않음");

        record(&other);
        assert_eq!(total(), 2, "무시목록 밖 도메인은 카운트");
    }

    #[test]
    fn request_timer_measures_and_restores() {
        assert_eq!(current_request_latency_us(), 0, "타이머 없으면 0");
        {
            let timer = RequestTimer::start();
            std::thread::sleep(Duration::from_millis(2));
            assert!(timer.elapsed_us() >= 1_000, "경과시간 측정");
            assert!(current_request_latency_us() >= 1_000, "기록 경로가 읽는 값");
        }
        assert_eq!(current_request_latency_us(), 0, "드롭 후 이전 값으로 복원");
    }

    #[test]
    /// Using the total would spike right after a restart.
    fn rolling_latency_uses_window_delta_not_persisted_total() {
        let mut history = MetricHistory::default();
        history.reset_baseline(
            MetricBucket {
                latency_sum_us: 9_000_000,
                latency_count: 100,
                cache_hits: 80,
                cache_lookups: 100,
                ..MetricBucket::default()
            },
            1_000,
        );
        history.sample(
            MetricBucket {
                latency_sum_us: 9_120_000,
                latency_count: 104,
                cache_hits: 83,
                cache_lookups: 104,
                ..MetricBucket::default()
            },
            1_001,
        );
        let recent = history.aggregate_recent(1_001, 60);
        assert_eq!(recent.latency_sum_us, 120_000);
        assert_eq!(recent.latency_count, 4);
        assert_eq!(recent.cache_hits, 3);
        assert_eq!(recent.cache_lookups, 4);
        let average_ms = recent.latency_sum_us as f64 / recent.latency_count as f64 / 1_000.0;
        assert_eq!(average_ms, 30.0);
    }

    #[test]
    fn history_points_keep_requested_long_range() {
        let mut history = MetricHistory::default();
        history.reset_baseline(MetricBucket::default(), 10_000);
        history.sample(
            MetricBucket {
                queries: 120,
                blocked: 30,
                latency_sum_us: 600_000,
                latency_count: 20,
                ..MetricBucket::default()
            },
            10_060,
        );
        let (_, points) = history.points(10_060, 3_600, 59);
        assert_eq!(points.len(), 59);
        assert_eq!(
            points.iter().map(|point| point.queries).sum::<u64>(),
            120,
            "구간을 나눠도 질의 수의 합은 보존되어야 합니다"
        );
        assert!(points.iter().any(|point| point.avg_latency_ms == 30.0));
    }

    #[test]
    fn history_bins_stay_on_the_clock_between_refreshes() {
        let mut history = MetricHistory::default();
        history.reset_baseline(MetricBucket::default(), 100_000);
        let mut total = 0;
        for sec in 100_001..=103_620 {
            total += sec % 7;
            history.sample(
                MetricBucket {
                    queries: total,
                    ..MetricBucket::default()
                },
                sec,
            );
        }
        let queries = |now| {
            let (width, points) = history.points(now, 3_600, 59);
            assert_eq!(width, 60);
            points.iter().map(|point| point.queries).collect::<Vec<_>>()
        };
        let first = queries(103_620);
        assert_eq!(
            first,
            queries(103_625),
            "다시 계산해도 같은 구간은 같은 값이어야 합니다"
        );
        assert_eq!(
            queries(103_680)[..58],
            first[1..],
            "다음 구간으로 넘어가면 한 칸씩 밀려야 합니다"
        );
        assert!(
            first[0] > 0,
            "가장 오래된 구간도 보관 범위 안에 있어야 합니다"
        );
    }

    #[test]
    fn history_bins_hold_whole_minutes() {
        let mut history = MetricHistory::default();
        let start = 1_000_020;
        history.reset_baseline(MetricBucket::default(), start);
        for minute in 1..=2 * 24 * 60 {
            history.sample(
                MetricBucket {
                    queries: minute * 10,
                    ..MetricBucket::default()
                },
                start + minute * 60,
            );
        }
        let now = start + 2 * 24 * 60 * 60;
        let (width, points) = history.points(now, 86_400, 59);
        assert_eq!(width, 1_440);
        assert!(
            points[..58].iter().all(|point| point.queries == 240),
            "구간마다 분 기록이 같은 수만큼 들어가야 합니다"
        );
        assert_eq!(points[0].ts_ms % 1_440_000, 0);
        assert_eq!(points[58].ts_ms, now * 1_000);
    }

    #[test]
    fn subscribe_receives_broadcast_events() {
        let (rec, stats) = channel(16, 100, 0, RecorderOpts::default(), PersistOpts::default());
        let mut subscription = stats.subscribe_after(None);

        rec.record(
            Transport::Do53Udp,
            Action::Blocked,
            "203.0.113.5".parse().unwrap(),
            Some(&Name::from_str("ads.example.com").unwrap()),
            Some(RecordType::A),
            true,
            true,
        );
        let ev = subscription
            .read(Duration::from_secs(2))
            .expect("구독이 닫혔다")
            .next()
            .expect("이벤트 수신");
        assert!(ev
            .name
            .as_ref()
            .map(Name::to_string)
            .is_some_and(|n| n.starts_with("ads.example.com")));
        assert_eq!(ev.action, "blocked");
        assert_eq!(ev.client.to_string(), "203.0.113.5");
    }

    #[test]
    fn subscribe_after_replays_only_missing_events() {
        let (rec, stats) = channel(32, 100, 0, RecorderOpts::default(), PersistOpts::default());
        for name in ["one.example", "two.example", "three.example"] {
            rec.record(
                Transport::Do53Udp,
                Action::Resolved,
                "192.0.2.10".parse().unwrap(),
                Some(&Name::from_str(name).unwrap()),
                Some(RecordType::A),
                true,
                true,
            );
        }
        for _ in 0..100 {
            if stats.recent(10).len() == 3 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut ordered = stats.recent(usize::MAX);
        ordered.reverse();
        assert_eq!(ordered.len(), 3);
        let mut subscription = stats.subscribe_after(Some(ordered[0].id));
        assert!(!subscription.replay_gap);
        let replay = replayed(&mut subscription);
        assert_eq!(replay.len(), 2);
        assert_eq!(replay[0].id, ordered[1].id);
        assert_eq!(replay[1].id, ordered[2].id);
    }

    #[test]
    /// A gap would make subscribers think they missed something.
    fn non_log_events_do_not_gap_log_ids() {
        let (rec, stats) = channel(32, 100, 0, RecorderOpts::default(), PersistOpts::default());
        rec.record(
            Transport::Do53Udp,
            Action::Resolved,
            "192.0.2.1".parse().unwrap(),
            Some(&Name::from_str("a.example").unwrap()),
            Some(RecordType::A),
            true,
            true,
        );

        rec.record(
            Transport::Do53Udp,
            Action::Resolved,
            "192.0.2.2".parse().unwrap(),
            Some(&Name::from_str("stat-only.example").unwrap()),
            Some(RecordType::A),
            false,
            true,
        );
        rec.record(
            Transport::Do53Udp,
            Action::Resolved,
            "192.0.2.3".parse().unwrap(),
            Some(&Name::from_str("b.example").unwrap()),
            Some(RecordType::A),
            true,
            true,
        );
        for _ in 0..100 {
            if stats.recent(10).len() == 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut ordered = stats.recent(usize::MAX);
        ordered.reverse();
        assert_eq!(ordered.len(), 2, "로그 이벤트만 recent에 로드되어야");
        assert_eq!(
            ordered[1].id,
            ordered[0].id + 1,
            "로그 ID는 연속이어야: 비로그/드롭 이벤트가 틈을 만들면 안 됨"
        );
        let mut subscription = stats.subscribe_after(Some(ordered[0].id));
        assert!(
            !subscription.replay_gap,
            "연속 ID이므로 replay_gap이 없어야"
        );
        assert_eq!(replayed(&mut subscription).len(), 1);
    }

    #[test]
    fn subscribe_after_reports_retention_gap() {
        let (rec, stats) = channel(32, 2, 0, RecorderOpts::default(), PersistOpts::default());
        for _ in 0..4 {
            rec.record(
                Transport::Do53Udp,
                Action::Resolved,
                "192.0.2.11".parse().unwrap(),
                None,
                None,
                true,
                true,
            );
        }
        // The background thread processes records. Two recent records also happens when only the
        // first two or three were processed, and then the record after #1 is still there with no
        // gap, so wait for the last one.
        for _ in 0..100 {
            if stats.recent(1).first().is_some_and(|event| event.id == 4) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let retained: Vec<u64> = stats.recent(10).iter().map(|event| event.id).collect();
        assert_eq!(retained, vec![4, 3], "기록 네 개가 다 처리되지 않았습니다");
        let mut subscription = stats.subscribe_after(Some(0));

        assert!(!subscription.replay_gap);
        assert_eq!(replayed(&mut subscription).len(), 2);
        let mut subscription = stats.subscribe_after(Some(1));
        assert!(subscription.replay_gap);
        let replay: Vec<u64> = replayed(&mut subscription)
            .iter()
            .map(|event| event.id)
            .collect();
        assert_eq!(replay, [3, 4], "남은 기록을 재생하지 않았다");
    }

    #[test]
    fn subscribe_after_reports_internal_id_gap() {
        let (_rec, stats) = channel(8, 8, 0, RecorderOpts::default(), PersistOpts::default());
        {
            let mut recent = stats.recent.lock_recover();
            push_event(
                &mut recent,
                QueryEvent {
                    id: 10,
                    ts_ms: now_ms(),
                    client: "192.0.2.1".parse().expect("테스트용 주소"),
                    name: Some(Name::from_str("one.example.").expect("테스트용 이름")),
                    qtype: "A".into(),
                    transport: "do53-udp",
                    action: "resolved",
                    rcode: "NOERROR".into(),
                    reason: String::new(),
                    stage: String::new(),
                    detail: String::new(),
                    answers: String::new(),
                    upstream: String::new(),
                    rule: String::new(),
                    list: String::new(),
                    latency_us: 0,
                    flags: 0,
                    client_id: String::new(),
                    response_size: 0,
                    log: true,
                    stat: true,
                },
            );
            push_event(
                &mut recent,
                QueryEvent {
                    id: 12,
                    ts_ms: now_ms(),
                    client: "192.0.2.1".parse().expect("테스트용 주소"),
                    name: Some(Name::from_str("three.example.").expect("테스트용 이름")),
                    qtype: "A".into(),
                    transport: "do53-udp",
                    action: "resolved",
                    rcode: "NOERROR".into(),
                    reason: String::new(),
                    stage: String::new(),
                    detail: String::new(),
                    answers: String::new(),
                    upstream: String::new(),
                    rule: String::new(),
                    list: String::new(),
                    latency_us: 0,
                    flags: 0,
                    client_id: String::new(),
                    response_size: 0,
                    log: true,
                    stat: true,
                },
            );
        }
        let mut subscription = stats.subscribe_after(Some(10));
        assert!(subscription.replay_gap);
        let replay = replayed(&mut subscription);
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].id, 12);
    }

    #[test]
    fn subscribe_after_reports_restart_gap_when_recent_is_empty() {
        let (_rec, stats) = channel(8, 8, 0, RecorderOpts::default(), PersistOpts::default());
        let mut subscription = stats.subscribe_after(Some(42));
        assert!(subscription.replay_gap);
        assert!(replayed(&mut subscription).is_empty());
    }

    #[test]
    /// Records it had not read left the ring, so the client must reconnect to learn of the gap.
    fn a_subscriber_that_falls_behind_is_closed() {
        let (rec, stats) = channel(1024, 64, 0, RecorderOpts::default(), PersistOpts::default());
        let mut subscription = stats.subscribe_after(None);
        record_resolved(&rec, 300);
        wait_collected(&stats, 300);
        assert!(
            subscription.read(Duration::ZERO).is_none(),
            "뒤처진 구독이 열려 있다"
        );
        assert!(subscription.read(Duration::ZERO).is_none());
        assert_eq!(
            stats.metrics.dropped_stream_events.load(Ordering::Relaxed),
            1,
            "닫힌 구독을 한 번만 세야 한다"
        );
    }

    #[test]
    /// What arrives after subscribing is not replayed, and replaying stops before it.
    fn replay_ends_where_live_records_begin() {
        let (rec, stats) = channel(64, 100, 0, RecorderOpts::default(), PersistOpts::default());
        record_resolved(&rec, 3);
        wait_collected(&stats, 3);
        let mut subscription = stats.subscribe_after(None);
        record_resolved(&rec, 2);
        wait_collected(&stats, 5);
        let replay: Vec<u64> = replayed(&mut subscription)
            .iter()
            .map(|event| event.id)
            .collect();
        assert_eq!(replay, [1, 2, 3], "구독 뒤에 온 기록을 재생했다");
        let live: Vec<u64> = subscription
            .read(Duration::ZERO)
            .expect("구독이 닫혔다")
            .map(|event| event.id)
            .collect();
        assert_eq!(live, [4, 5]);
    }

    #[test]
    /// One read never copies the whole ring.
    fn a_long_replay_is_read_in_pieces() {
        let (rec, stats) = channel(64, 4096, 0, RecorderOpts::default(), PersistOpts::default());
        record_resolved(&rec, 2_000);
        wait_collected(&stats, 2_000);
        let mut subscription = stats.subscribe_after(None);
        let first = subscription
            .read(Duration::ZERO)
            .expect("구독이 닫혔다")
            .count();
        assert!(first > 0 && first < 2_000, "한 번에 {first}건을 읽었다");
        let rest = replayed(&mut subscription);
        assert!(
            rest.iter()
                .map(|event| event.id)
                .eq(first as u64 + 1..=2_000),
            "재생이 빠지거나 겹쳤다"
        );
    }

    #[test]
    /// The kept record reaches the shard only when the guard drops, so it is collected after the
    /// records pushed meanwhile.
    fn a_pending_response_gives_its_size_to_the_record_made_before_it() {
        let opts = RecorderOpts {
            querylog: true,
            ..RecorderOpts::default()
        };
        let (recorder, stats) = channel(8, 8, 0, opts, PersistOpts::default());
        let record = |name: &str, response_size: u16| {
            recorder.record_detailed(
                Transport::Do53Udp,
                Action::Resolved,
                "198.51.100.4".parse().unwrap(),
                &Name::from_str(name).unwrap(),
                Some(RecordType::A),
                true,
                true,
                EventDiag {
                    response_size,
                    ..EventDiag::default()
                },
            );
        };
        {
            let mut pending = PendingResponse::open(Some(&recorder));
            record("kept.example", 0);
            {
                let mut inner = PendingResponse::open(Some(&recorder));
                inner.sent(Sent::whole(&[0]));
            }
            record("second.example", 0);
            record("known.example", 77);
            pending.sent(Sent::whole(&[0; 300]));
        }
        {
            let _unsent = PendingResponse::open(Some(&recorder));
            record("unsent.example", 0);
        }
        record("outside.example", 0);

        wait_collected(&stats, 5);
        let mut events = stats.recent(8);
        events.sort_by_key(|event| event.id);
        let logged: Vec<_> = events
            .iter()
            .map(|event| {
                let name = event.name.as_ref().map(Name::to_string).unwrap_or_default();
                (name, event.response_size)
            })
            .collect();
        let expected = [
            ("second.example.", 0),
            ("known.example.", 77),
            ("kept.example.", 300),
            ("unsent.example.", 0),
            ("outside.example.", 0),
        ];
        assert!(
            logged.iter().map(|(n, s)| (n.as_str(), *s)).eq(expected),
            "응답 크기를 엉뚱한 레코드에 붙였다: {logged:?}"
        );
    }

    fn record_resolved(recorder: &Recorder, count: usize) {
        let name = Name::from_str("a-fairly-long-name-for-record-size.example.com").unwrap();
        for _ in 0..count {
            recorder.record(
                Transport::Do53Udp,
                Action::Resolved,
                "198.51.100.4".parse().unwrap(),
                Some(&name),
                Some(RecordType::A),
                true,
                true,
            );
        }
    }

    fn wait_collected(stats: &Stats, id: u64) {
        for _ in 0..400 {
            if stats.recent(1).first().is_some_and(|event| event.id == id) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("기록 {id}까지 처리되지 않았다");
    }
}
