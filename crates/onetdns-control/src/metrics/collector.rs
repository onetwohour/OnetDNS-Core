//! The collector's side of the shards: taking their records into the top lists, the recent log
//! and the disk writer, and the requests it answers.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

use onetdns_core::MutexExt;

use super::anonymize::{AnonymizePrefixes, AnonymizeState};
use super::event::recent_from_events;
use super::top::{count_record, TopCounters};
use super::totals::Metrics;
use super::{records, retention_cutoff_us};
use crate::querylog::recent::{mask_records, RecentLog};
use crate::querylog::record::flag;
use crate::querylog::writer::DiskLog;

/// A wake signal for the shards, or a request the collector answers.
pub(super) enum CollectorEvent {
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

pub(super) fn mask_recorded(
    prefixes: AnonymizePrefixes,
    recent: &Mutex<RecentLog>,
    top: &Mutex<TopCounters>,
) {
    recent.lock_recover().mask(prefixes);
    top.lock_recover().mask_clients(prefixes);
}

/// Under load, shards keep draining at this interval.
pub(super) const BUSY_DRAIN_INTERVAL: Duration = Duration::from_millis(1);

/// What the collector needs to take records in.
pub(super) struct Collect<'a> {
    pub(super) metrics: &'a Metrics,
    pub(super) top: &'a Mutex<TopCounters>,
    pub(super) recent: &'a Mutex<RecentLog>,
    pub(super) arrived: &'a Condvar,
    pub(super) disk: &'a Mutex<Option<Arc<DiskLog>>>,
    pub(super) anonymize: &'a AnonymizeState,
    pub(super) retention_ms: &'a AtomicU64,
    pub(super) log_cap: &'a AtomicUsize,
}

impl Collect<'_> {
    /// Empties every shard into the top lists and the query log, then wakes subscribers. `spare` is
    /// swapped with each shard's buffers, so neither side allocates again. True if any shard had
    /// records.
    pub(super) fn drain(&self, spare: &mut (Vec<u8>, Vec<u8>)) -> bool {
        let (mut seen, mut logged) = (false, false);
        for shard in self.metrics.shards() {
            let Some(log_count) = shard.take(spare) else {
                continue;
            };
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

/// The predecessor's events come first with their IDs; the ones counted here follow, numbered after
/// them. Nothing reads these IDs yet, as the successor's dashboard starts after the merge.
pub(super) fn merge_carried(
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

#[cfg(test)]
mod tests;
