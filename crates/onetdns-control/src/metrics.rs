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
mod sampler;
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

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::querylog::record::RecordView;
use collector::CollectorEvent;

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
    let stats = Stats::open(persist, log_cap, retention_secs, &opts);
    let (tx, rx) = mpsc::sync_channel(queue.max(1));
    let log_cap = Arc::new(AtomicUsize::new(log_cap.max(1)));
    let idle = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = sampler::spawn(Arc::downgrade(&stats.metrics), stop.clone());
    let collector = collector::spawn(
        stats.clone(),
        log_cap.clone(),
        idle.clone(),
        stop.clone(),
        rx,
    );
    // Files saved while whole addresses were kept.
    if let Some(prefixes) = opts.anonymize {
        let _ = tx.send(CollectorEvent::Anonymize(prefixes));
    }
    let runtime = Arc::new(RecorderRuntime {
        stop,
        sampler: Mutex::new(sampler),
        collector: Mutex::new(collector),
    });
    let recorder = Recorder::new(&stats, &opts, tx, idle, log_cap, runtime);
    (recorder, stats)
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
