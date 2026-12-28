//! Live delivery: replaying the query log from where a client left off, then following it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;

use super::event::QueryEvent;
use super::stats::Stats;
use super::totals::Metrics;
use super::{records, retention_cutoff_us};
use crate::querylog::recent::RecentLog;
use crate::querylog::record::RecordView;

/// Most record bytes one subscription read copies out of the ring.
const READ_BYTES: usize = 64 * 1024;

/// The last record a client read. A run that never stored a record's ID gives it out again, so
/// the record's time tells it from another under the same ID.
#[derive(Clone, Copy, Debug)]
pub struct LastRead {
    pub id: u64,
    pub ts_ms: u64,
}

/// Reads the query log from where a client left off, then follows it. Records it has not read can
/// leave the ring; it is then closed, so the client reconnects and learns of the gap.
pub struct QuerySubscription {
    recent: Arc<Mutex<RecentLog>>,
    arrived: Arc<Condvar>,
    metrics: Arc<Metrics>,
    retention_ms: Arc<AtomicU64>,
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
    pub(super) fn after(stats: &Stats, last: Option<LastRead>) -> Self {
        let ring = stats.recent.lock_recover();
        let live_from = ring.next_id();
        let first = ring.first_id().unwrap_or(live_from);
        let (start, replay_gap) = match last {
            None => (first, false),
            Some(last) => {
                let next = last.id.saturating_add(1);
                let read = ring.newest_below(next).is_some_and(|(id, record)| {
                    id == last.id && record.ts_us() / 1_000 == last.ts_ms
                });
                if read {
                    (next, !ring.holds_from(next))
                } else {
                    // Gone, or another record under its ID: what the client missed is unknown.
                    (first, true)
                }
            }
        };
        let next_id = start.max(ring.evicted_below());
        drop(ring);
        QuerySubscription {
            recent: stats.recent.clone(),
            arrived: stats.arrived.clone(),
            metrics: stats.metrics.clone(),
            retention_ms: stats.retention_ms.clone(),
            next_id,
            live_from,
            replay_gap,
            closed: false,
            copied: CopiedRecords::default(),
        }
    }

    /// Records from before subscribing are left. Until they are read, no read returns later ones.
    pub fn replaying(&self) -> bool {
        self.next_id < self.live_from
    }

    #[cfg(test)]
    pub(super) fn next_id(&self) -> u64 {
        self.next_id
    }

    /// The next records, oldest first, waiting up to `timeout` for one. None once it fell behind.
    pub fn read(&mut self, timeout: Duration) -> Option<impl Iterator<Item = QueryEvent> + '_> {
        if self.closed {
            return None;
        }
        let deadline = Instant::now() + timeout;
        let cutoff = retention_cutoff_us(self.retention_ms.load(Ordering::Acquire));
        let mut recent = self.recent.lock_recover();
        loop {
            if recent.lost_for(self.next_id, self.live_from) {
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
                self.next_id = id.saturating_add(1);
                if record.ts_us() >= cutoff {
                    self.copied.push(id, &record);
                }
            }
            if !self.copied.ids.is_empty() {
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

/// Records copied out of the ring so conversion runs without its lock.
#[derive(Default)]
pub(super) struct CopiedRecords {
    ids: Vec<u64>,
    bytes: Vec<u8>,
}

impl CopiedRecords {
    pub(super) fn of<'a>(picked: impl IntoIterator<Item = (u64, RecordView<'a>)>) -> Self {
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

    pub(super) fn events(&self) -> impl Iterator<Item = QueryEvent> + '_ {
        self.ids
            .iter()
            .zip(records(&self.bytes))
            .map(|(id, record)| QueryEvent::from_record(*id, &record))
    }
}

#[cfg(test)]
mod tests;
