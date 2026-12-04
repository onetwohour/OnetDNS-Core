//! Metric collection and live delivery. The data path encodes each query as a binary record into
//! a bounded per-worker shard and returns at once; a full shard drops the record but never the
//! totals, which stay exact under the shard locks. A collector thread swaps the shard buffers out
//! and feeds the top lists and the query log, which subscribers read on their own threads.
//!
//! This path must never block query handling: waiting for the collector turns metric collection
//! into an outage.

mod anonymize;
mod collector;
mod event;
mod history;
mod ignored;
mod recorder;
mod save;
mod shard;
mod stats;
mod store;
mod subscription;
#[cfg(test)]
mod testing;
mod top;
mod totals;

pub use anonymize::AnonymizePrefixes;
pub use event::QueryEvent;
pub(crate) use event::{intern_action, intern_transport};
pub(crate) use history::MetricBucket;
pub use history::MetricPoint;
pub use recorder::{PendingResponse, QueryName, Recorder, RecorderOpts, RequestTimer};
pub use save::PersistOpts;
pub use stats::Stats;
pub use store::StoreOpts;
pub use subscription::QuerySubscription;
pub(crate) use top::TOP_CAP;
pub use top::{TopCounters, TopLists};
pub use totals::{Metrics, MetricsSnapshot};

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use onetdns_core::{MutexExt, SnapshotCell};

use crate::querylog::record::RecordView;
use crate::querylog::store::Catalog;
use crate::querylog::writer::DiskLog;
use anonymize::AnonymizeState;
use collector::{mask_recorded, merge_carried, Collect, CollectorEvent, BUSY_DRAIN_INTERVAL};
use event::events;
use ignored::IgnoredNames;
use save::{flush_persist, PersistWarnings};
use store::{initial_log, open_store, warn_store_unusable};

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
                        let state = metrics_t.with_history(|seconds, minutes| {
                            let recent = buf.lock_recover();
                            crate::persist::encode_carried(
                                &stats_line,
                                events(&recent),
                                recent.next_id(),
                                seconds,
                                minutes,
                            )
                        });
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
