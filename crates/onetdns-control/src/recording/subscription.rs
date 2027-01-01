use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use onetdns_core::MutexExt;

use crate::metrics::Metrics;
use crate::querylog::recent::RecentLog;
use crate::querylog::{CopiedRecords, QueryEvent};
use crate::recording::retention_cutoff_us;
use crate::recording::stats::Stats;

/// Most record bytes one read copies out of the ring.
const READ_BYTES: usize = 64 * 1024;

/// An ID can be given out twice across runs, so the time tells the records apart.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LastRead {
    pub id: u64,
    pub ts_ms: u64,
}

pub(crate) struct QuerySubscription {
    recent: Arc<Mutex<RecentLog>>,
    metrics: Arc<Metrics>,
    retention_ms: Arc<AtomicU64>,
    next_id: u64,
    live_from: u64,
    /// Some events from before subscribing are gone.
    pub replay_gap: bool,
    closed: bool,
}

impl Stats {
    pub(crate) fn subscribe_after(&self, last: Option<LastRead>) -> QuerySubscription {
        let ring = self.recent.lock_recover();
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
                    (first, true)
                }
            }
        };
        let next_id = start.max(ring.evicted_below());
        drop(ring);
        QuerySubscription {
            recent: self.recent.clone(),
            metrics: self.metrics.clone(),
            retention_ms: self.retention_ms.clone(),
            next_id,
            live_from,
            replay_gap,
            closed: false,
        }
    }
}

impl QuerySubscription {
    pub fn replaying(&self) -> bool {
        self.next_id < self.live_from
    }

    pub fn read<'a>(
        &mut self,
        copied: &'a mut CopiedRecords,
    ) -> Option<impl Iterator<Item = QueryEvent> + 'a> {
        if self.closed {
            return None;
        }
        let cutoff = retention_cutoff_us(self.retention_ms.load(Ordering::Acquire));
        let recent = self.recent.lock_recover();
        if recent.lost_for(self.next_id, self.live_from) {
            drop(recent);
            self.fall_behind();
            return None;
        }
        let replaying = self.replaying();
        copied.clear();
        let from = recent.index_after(self.next_id.saturating_sub(1));
        for (id, record) in recent.iter_from(from) {
            let full = copied.bytes.len() + record.bytes().len() > READ_BYTES;
            if (replaying && id >= self.live_from) || (full && !copied.ids.is_empty()) {
                break;
            }
            self.next_id = id.saturating_add(1);
            if record.ts_us() >= cutoff {
                copied.push(id, &record);
            }
        }
        drop(recent);
        if replaying && copied.ids.is_empty() {
            self.next_id = self.live_from;
        }
        Some(copied.events())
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

#[cfg(test)]
#[path = "../../tests/unit/recording/subscription.rs"]
mod tests;
