//! The data path never waits for the collector: a full shard drops the record.

mod collector;
mod event_count;
mod ignored;
mod options;
mod recorder;
mod sampler;
mod stats;
mod store;
mod subscription;
#[cfg(test)]
#[path = "../tests/unit/recording/testing.rs"]
pub mod testing;
mod warnings;

pub(crate) use event_count::EventCount;
pub use options::{PersistOpts, RecorderOpts, StoreOpts};
pub use recorder::{QueryName, QueryRecord, Recorder};
pub use stats::{PersistChange, Stats};
pub(crate) use subscription::{LastRead, QuerySubscription};

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use stats::CollectorEvent;

struct RecorderRuntime {
    stop: Arc<AtomicBool>,
    sampler: Mutex<Option<std::thread::JoinHandle<()>>>,
    collector_events: mpsc::SyncSender<CollectorEvent>,
    collector: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for RecorderRuntime {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Waits only while the queue is full, which the collector empties.
        let _ = self.collector_events.send(CollectorEvent::Stop);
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

fn retention_cutoff_us(retention_ms: u64) -> u64 {
    if retention_ms == 0 {
        return 0;
    }
    onetdns_core::unix_now_us().saturating_sub(retention_ms.saturating_mul(1_000))
}

pub fn channel(
    queue: usize,
    log_cap: usize,
    retention_secs: u64,
    opts: RecorderOpts,
    persist: PersistOpts,
) -> (Recorder, Stats) {
    let (tx, rx) = mpsc::sync_channel(queue.max(1));
    let stats = Stats::open(persist, log_cap, retention_secs, &opts, tx.clone());
    let log_cap = Arc::new(AtomicUsize::new(log_cap.max(1)));
    let idle = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = sampler::spawn(Arc::downgrade(&stats.metrics), stop.clone());
    let collector = collector::spawn(stats.clone(), log_cap.clone(), idle.clone(), rx);
    // The files may hold whole addresses from before.
    if let Some(prefixes) = opts.anonymize {
        let _ = tx.send(CollectorEvent::Anonymize(prefixes));
    }
    let runtime = Arc::new(RecorderRuntime {
        stop,
        sampler: Mutex::new(sampler),
        collector_events: tx.clone(),
        collector: Mutex::new(collector),
    });
    let recorder = Recorder::new(&stats, &opts, tx, idle, log_cap, runtime);
    (recorder, stats)
}
