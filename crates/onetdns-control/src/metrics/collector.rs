//! The collector thread: taking the shards' records into the top lists, the recent log and the disk
//! writer, answering the recorder's requests, and saving the stats file.

use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::{unix_now_us, MutexExt};

use super::anonymize::AnonymizePrefixes;
use super::save::PersistWarnings;
use super::stats::Stats;
use super::top::count_record;
use super::totals::Totals;
use super::{records, retention_cutoff_us};
use crate::persist::UnreadStats;
use crate::querylog::recent::mask_records;
use crate::querylog::record::flag;

/// A wake signal, or a request the collector answers.
pub(super) enum CollectorEvent {
    /// A record entered an empty shard, or the stats file settings changed.
    Ready,
    /// Counts everything still queued, gives the stats file up, then replies with the state for a
    /// successor, at most this many bytes.
    Export(usize, mpsc::SyncSender<Vec<u8>>),
    /// Counts everything still queued, then adds a predecessor's state.
    Merge(Box<crate::persist::CarriedStats>, mpsc::SyncSender<()>),
    /// Counts everything still queued, then writes it to disk, and replies how that went.
    Save(mpsc::SyncSender<Result<(), String>>),
    /// Counts everything still queued, then moves the stats file, saving to both.
    MoveFile(Option<std::path::PathBuf>, mpsc::SyncSender<()>),
    /// Counts everything still queued, then deletes every logged query and replies with the ID
    /// they were all numbered below.
    Clear(mpsc::SyncSender<std::io::Result<u64>>),
    /// Masks the clients already recorded, in memory and on disk.
    Anonymize(AnonymizePrefixes),
    /// Counts what the shards still hold, saves the stats file, and ends the collector.
    Stop,
}

/// Under load, shards keep draining at this interval.
const BUSY_DRAIN_INTERVAL: Duration = Duration::from_millis(1);

/// Starts the collector thread. It runs until `Stop` comes, then counts what the shards still hold
/// and saves the stats file.
pub(super) fn spawn(
    stats: Stats,
    log_cap: Arc<AtomicUsize>,
    idle: Arc<AtomicBool>,
    events: mpsc::Receiver<CollectorEvent>,
) -> Option<JoinHandle<()>> {
    let collector = Collector::new(stats, log_cap);
    let spawned = std::thread::Builder::new()
        .name("onetdns-metrics-collector".into())
        .spawn(move || collector.run(&events, &idle));
    match spawned {
        Ok(thread) => Some(thread),
        Err(error) => {
            onetdns_core::warn!(event = "metrics.collector_start_failed", %error, "Could not start the statistics writer thread; query logging is disabled");
            None
        }
    }
}

/// What the collector fills, and when it last saved the stats file.
struct Collector {
    stats: Stats,
    log_cap: Arc<AtomicUsize>,
    /// Swapped with each shard's buffers, so neither side allocates again.
    spare: (Vec<u8>, Vec<u8>),
    warnings: PersistWarnings,
    last_save: Instant,
    /// Something changed since the stats file was last saved.
    dirty: bool,
}

impl Collector {
    fn new(stats: Stats, log_cap: Arc<AtomicUsize>) -> Self {
        Collector {
            stats,
            log_cap,
            spare: (Vec::new(), Vec::new()),
            warnings: PersistWarnings::default(),
            last_save: Instant::now(),
            dirty: false,
        }
    }

    fn run(mut self, events: &mpsc::Receiver<CollectorEvent>, idle: &AtomicBool) {
        loop {
            let mut busy = self.drain();
            if !busy {
                // Records arriving between the first drain and the idle flag are caught by the
                // recheck after setting it. The first record after that clears the flag and sends a
                // wake token.
                idle.store(true, Ordering::Release);
                busy = self.drain();
            }
            if busy {
                idle.store(false, Ordering::Release);
            }
            let event = match self.wait(busy) {
                Some(wait) => events.recv_timeout(wait),
                None => events.recv().map_err(mpsc::RecvTimeoutError::from),
            };
            match event {
                Ok(event) => {
                    if self.answer(event).is_break() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            self.expire();
            self.save_if_due();
        }
        let _ = self.save();
    }

    /// How long to sleep before draining again. While the shards have work, records do not wake
    /// the collector, so it looks again shortly. Idle, it sleeps until a record or a request wakes
    /// it, or until the stats file is due or the first logged query expires.
    fn wait(&self, busy: bool) -> Option<Duration> {
        if busy {
            return Some(BUSY_DRAIN_INTERVAL);
        }
        self.save_due().into_iter().chain(self.expiry_due()).min()
    }

    /// Time left until the first logged query is older than the retention.
    fn expiry_due(&self) -> Option<Duration> {
        let retention_ms = self.stats.retention_ms.load(Ordering::Acquire);
        if retention_ms == 0 {
            return None;
        }
        let first = self.stats.recent.lock_recover().first_ts()?;
        let expires = first.saturating_add(retention_ms.saturating_mul(1_000));
        // Older than the cutoff, not equal to it.
        let left = expires.saturating_add(1).saturating_sub(unix_now_us());
        Some(Duration::from_micros(left))
    }

    /// Drops the logged queries at the front that are older than the retention.
    fn expire(&self) {
        let cutoff = self.stats.cutoff_us();
        self.stats.recent.lock_recover().expire(cutoff);
    }

    /// A request that waits for a reply first counts what the shards hold, as records may have
    /// entered them since the last drain.
    fn answer(&mut self, event: CollectorEvent) -> ControlFlow<()> {
        match event {
            CollectorEvent::Stop => return ControlFlow::Break(()),
            CollectorEvent::Ready => {}
            CollectorEvent::Export(max_bytes, reply) => {
                let counted = self.drain_cut();
                let (handed, unread) = self.stats.release_file(counted, &mut self.warnings);
                let _ = reply.send(self.export(handed, unread.as_ref(), max_bytes));
            }
            CollectorEvent::Merge(carried, reply) => {
                self.drain();
                self.merge(*carried);
                self.dirty = true;
                let _ = reply.send(());
            }
            CollectorEvent::Save(reply) => {
                let counted = self.drain_cut();
                let disk = self.stats.disk.lock_recover().clone();
                let synced = disk.map_or(Ok(()), |disk| disk.sync());
                let saved = self.save_at(counted);
                let _ = reply.send(synced.and(saved).map_err(|error| error.to_string()));
            }
            CollectorEvent::MoveFile(next, reply) => {
                let counted = self.drain_cut();
                let saved = self.stats.move_file_at(counted, next, &mut self.warnings);
                self.last_save = Instant::now();
                self.dirty = saved.is_err();
                let _ = reply.send(());
            }
            CollectorEvent::Clear(reply) => {
                self.drain();
                let _ = reply.send(self.clear());
            }
            CollectorEvent::Anonymize(prefixes) => {
                self.mask(prefixes);
                if let Some(disk) = self.stats.disk.lock_recover().as_ref() {
                    disk.mask(prefixes);
                }
                self.dirty = true;
                // Whole addresses must not stay on disk until the next period.
                let _ = self.save();
            }
        }
        ControlFlow::Continue(())
    }

    /// Empties every shard into the top lists and the query log, then wakes subscribers. True if any
    /// shard had records.
    fn drain(&mut self) -> bool {
        self.drain_counting(None)
    }

    /// [`Self::drain`], giving what the shards had counted as each was emptied: the totals of
    /// exactly the queries the top lists now hold.
    fn drain_cut(&mut self) -> Totals {
        let mut counted = Totals::default();
        self.drain_counting(Some(&mut counted));
        counted
    }

    fn drain_counting(&mut self, mut cut: Option<&mut Totals>) -> bool {
        let (mut seen, mut logged) = (false, false);
        for shard in self.stats.metrics.shards() {
            let Some(log_count) = shard.take(&mut self.spare, cut.as_deref_mut()) else {
                continue;
            };
            seen = true;
            let masked = self.stats.anonymize.load();
            if let Some(prefixes) = masked {
                mask_records(&mut self.spare.0, prefixes);
                mask_records(&mut self.spare.1, prefixes);
            }
            logged |= !self.spare.0.is_empty();
            self.take_log(&self.spare.0, log_count, masked);
            if !self.spare.1.is_empty() {
                let mut top = self.stats.top.lock_recover();
                for record in records(&self.spare.1) {
                    count_record(&record, masked, &mut top);
                }
            }
            self.spare.0.clear();
            self.spare.1.clear();
        }
        if logged {
            self.stats.arrived.notify_all();
        }
        self.dirty |= seen;
        seen
    }

    /// Assigns IDs, counts top lists, keeps the last `log_cap` records and queues all for disk.
    fn take_log(&self, bytes: &[u8], count: usize, masked: Option<AnonymizePrefixes>) {
        if bytes.is_empty() {
            return;
        }
        let log_cap = self.log_cap.load(Ordering::Acquire).max(1);
        let mut recent = self.stats.recent.lock_recover();
        // A store about to open needs them all; the trim below hands it the older ones.
        let keep_from = if recent.holding() {
            0
        } else {
            count.saturating_sub(log_cap)
        };
        let mut top = self.stats.top.lock_recover();
        let first_id = recent.next_id();
        let (mut taken, mut end, mut keep_at) = (0, 0, 0);
        for record in records(bytes) {
            if taken == keep_from {
                keep_at = end;
            }
            if record.flags() & flag::STAT != 0 {
                count_record(&record, masked, &mut top);
            }
            end += record.bytes().len();
            taken += 1;
        }
        if let Some(disk) = self.stats.disk.lock_recover().as_ref() {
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
        let retention_ms = self.stats.retention_ms.load(Ordering::Acquire);
        recent.trim(log_cap, retention_cutoff_us(retention_ms));
    }

    /// Deletes every logged query, on disk first, and gives the ID they were all numbered below.
    /// Logging is this thread's work, so nothing is logged meanwhile. If deleting on disk fails,
    /// memory is kept too; clearing only one would bring back records thought deleted at restart.
    fn clear(&self) -> std::io::Result<u64> {
        let mut recent = self.stats.recent.lock_recover();
        let disk = self.stats.disk.lock_recover().clone();
        if let Some(disk) = disk {
            disk.clear(recent.next_id())?;
        }
        recent.clear();
        Ok(recent.next_id())
    }

    /// What a successor goes on counting from: `totals`, the top lists and the graph history, and
    /// the stats file `unread` when this process could not read it. The store takes no more
    /// records from this process, and the successor reads them there, so the query log goes along
    /// only when no store is open.
    fn export(&self, totals: Totals, unread: Option<&UnreadStats>, max_bytes: usize) -> Vec<u8> {
        let stats = &self.stats;
        let disk = stats.disk.lock_recover().clone();
        if let Some(disk) = &disk {
            disk.seal();
        }
        stats.metrics.sample_now();
        let stats_line = crate::persist::stats_json(totals, &stats.top.lock_recover(), None);
        stats.metrics.with_history(|seconds, minutes| {
            let recent = stats.recent.lock_recover();
            crate::persist::encode_carried(
                &stats_line,
                unread,
                disk.is_none().then_some(&*recent),
                recent.next_id(),
                seconds,
                minutes,
                max_bytes,
            )
        })
    }

    /// Adds a predecessor's state, its clients masked as ours. Its records come first with their
    /// IDs; the ones logged here follow, numbered after them. Nothing reads these IDs yet, as the
    /// successor's dashboard starts after the merge.
    fn merge(&self, carried: crate::persist::CarriedStats) {
        let crate::persist::CarriedStats {
            saved,
            recent: mut theirs,
            seconds,
            minutes,
            unread: _,
        } = carried;
        let stats = &self.stats;
        let masked = stats.anonymize.load();
        stats.metrics.carry(saved.totals);
        stats.metrics.add_history(seconds, minutes);
        stats
            .top
            .lock_recover()
            .add_counts(saved.domains, saved.blocked, saved.clients, masked);
        if let Some(prefixes) = masked {
            theirs.mask(prefixes);
        }

        let offset = theirs.next_id() - 1;
        let mut recent = stats.recent.lock_recover();
        let mut ours = std::mem::replace(&mut *recent, theirs);
        ours.shift_ids(offset);
        recent.append(ours);
        recent.trim(
            self.log_cap.load(Ordering::Acquire).max(1),
            retention_cutoff_us(stats.retention_ms.load(Ordering::Acquire)),
        );
    }

    /// Masks the clients already recorded in memory.
    fn mask(&self, prefixes: AnonymizePrefixes) {
        self.stats.recent.lock_recover().mask(prefixes);
        self.stats.top.lock_recover().mask_clients(prefixes);
    }

    /// Saves the stats file once the period has passed since the last save, if anything changed.
    fn save_if_due(&mut self) {
        if self.save_due() == Some(Duration::ZERO) {
            let _ = self.save();
        }
    }

    /// Time left until the stats file is due, if anything changed and a file is named.
    fn save_due(&self) -> Option<Duration> {
        if !self.dirty {
            return None;
        }
        let period = self.stats.save_period()?;
        Some(period.saturating_sub(self.last_save.elapsed()))
    }

    /// Counts what is still queued and writes the stats file, if the settings name one.
    fn save(&mut self) -> std::io::Result<()> {
        let counted = self.drain_cut();
        self.save_at(counted)
    }

    /// Writes the stats file with the totals of `counted`. What a failed write held is written
    /// again next period, even with nothing new.
    fn save_at(&mut self, counted: Totals) -> std::io::Result<()> {
        let saved = self.stats.save_named(counted, &mut self.warnings);
        self.last_save = Instant::now();
        self.dirty = saved.is_err();
        saved
    }
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/collector.rs"]
mod tests;
