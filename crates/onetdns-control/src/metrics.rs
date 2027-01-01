mod history;
mod shard;
mod top;
mod totals;

pub use history::{GraphRange, MetricPoint};
pub(crate) use history::{MetricBucket, MAX_MINUTES, MAX_SECONDS};
pub(crate) use shard::{waiting, Batch, Pushed, Taken};
pub(crate) use top::{ClientNet, TOP_CAP};
pub use top::{TopCounters, TopLists};
pub(crate) use totals::Tally;
pub use totals::Totals;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use onetdns_core::{unix_now, MutexExt};

use history::MetricHistory;
use shard::Shards;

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
    pub(crate) fn push(
        &self,
        record: &[u8],
        tally: &Tally,
        log: bool,
        stat: bool,
    ) -> Result<Pushed, u64> {
        self.shards.push(record, tally, log, stat)
    }

    pub(crate) fn take(&self) -> (Totals, Taken<'_>) {
        self.shards.take()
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

    pub(crate) fn total_of(&self, shards: Totals) -> Totals {
        let mut totals = *self.carried.lock_recover();
        totals.add(self.counted_with(shards));
        totals
    }

    pub(crate) fn carry(&self, totals: Totals) {
        self.carried.lock_recover().add(totals);
    }

    pub(crate) fn sample_now(&self) -> Totals {
        let mut history = self.history.lock_recover();
        let counted = self.counted();
        history.sample(counted, unix_now());
        counted
    }

    pub(crate) fn set_history_retention(&self, retention_secs: u64) {
        self.history.lock_recover().retention_secs = retention_secs;
    }

    pub(crate) fn add_history(&self, seconds: Vec<MetricBucket>, minutes: Vec<MetricBucket>) {
        self.history
            .lock_recover()
            .merge(seconds, minutes, unix_now());
    }

    pub fn history(&self, range: GraphRange, now_sec: u64) -> Vec<MetricPoint> {
        self.sample_now();
        self.history.lock_recover().points(range, now_sec)
    }

    pub(crate) fn with_history<R>(
        &self,
        f: impl FnOnce(&VecDeque<MetricBucket>, &VecDeque<MetricBucket>) -> R,
    ) -> R {
        let history = self.history.lock_recover();
        let (seconds, minutes) = history.intervals();
        f(seconds, minutes)
    }
}

#[cfg(test)]
#[path = "../tests/unit/metrics.rs"]
mod tests;
