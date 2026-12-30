//! The read handle: recent queries, search, top lists, subscriptions, and where the log is saved.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use onetdns_core::MutexExt;

use super::anonymize::AnonymizeState;
use super::collector::CollectorEvent;
use super::event::QueryEvent;
use super::event_count::EventCount;
use super::recorder::{RecorderOpts, COLLECTOR_GONE};
use super::retention_cutoff_us;
use super::save::{flush_stats, PersistOpts, PersistWarnings};
use super::store::{continues, initial_log, open_store, warn_store_unusable};
use super::subscription::{CopiedRecords, LastRead, QuerySubscription};
use super::top::{TopCounters, TopLists};
use super::totals::{Metrics, Totals};
use crate::persist::{SavedStats, UnreadStats};
use crate::querylog::recent::RecentLog;
use crate::querylog::store::{search, Hits, Scan, Store};
use crate::querylog::writer::{self, DiskLog};
use crate::querylog::LogQuery;

/// Most one search reads from disk; past it, the page ends early with a cursor.
const SEARCH_BUDGET: u64 = 32 << 20;

#[derive(Clone)]
/// Read-side handle for the dashboard.
pub struct Stats {
    pub metrics: Arc<Metrics>,
    pub(crate) recent: Arc<Mutex<RecentLog>>,
    /// Advances when records reach `recent`, and when a dashboard that follows them needs its
    /// publisher.
    pub(crate) arrived: Arc<EventCount>,
    pub top: Arc<Mutex<TopCounters>>,

    pub(super) retention_ms: Arc<AtomicU64>,

    pub(super) anonymize: Arc<AnonymizeState>,

    /// Its stats file changes only on the collector, which alone saves it.
    persist: Arc<RwLock<PersistOpts>>,
    pub(super) unread: Arc<Mutex<Option<Unread>>>,
    /// The mark of the handover that gave this process a stats file its predecessor could not read.
    /// Every save carries it.
    pub(super) handover: Arc<OnceLock<u64>>,
    /// Told when `persist` changes, as it schedules the saves.
    collector: mpsc::SyncSender<CollectorEvent>,

    /// Disk writer while the store is open, whose store searches read. Lock after `recent`; clone
    /// out before blocking calls.
    pub(super) disk: Arc<Mutex<Option<Arc<DiskLog>>>>,
}

/// A stats file whose counts are not all in memory: all of them, or what it holds beyond `base`.
/// It is not written until a save reads it.
pub(super) struct Unread {
    pub(super) path: PathBuf,
    pub(super) base: Option<SavedStats>,
    /// Handed over unread with this mark and these counts, the last ones when handed over again. A
    /// file carrying the mark was written by a successor that read it and started from no more
    /// than these, so what it holds beyond them memory does not have.
    pub(super) handed: Option<(u64, SavedStats)>,
}

impl Unread {
    /// What `saved`, the counts the file holds now, has that memory does not.
    fn beyond_memory(&self, saved: SavedStats) -> SavedStats {
        let base = match &self.handed {
            Some((handover, handed)) if saved.handover == Some(*handover) => Some(handed),
            _ => self.base.as_ref(),
        };
        match base {
            Some(base) => saved.since(base),
            None => saved,
        }
    }
}

/// A change of where statistics and the query log are saved, of which what could fail is done.
/// Dropped, it leaves everything as it was.
#[must_use]
pub struct PersistChange {
    from: PersistOpts,
    next: PersistOpts,
    store: Reopen,
}

enum Reopen {
    /// The open store stays, under the new limits.
    Keep,
    /// The open store closes for this one, not written or trimmed yet. For none when there is
    /// none, or when the optional one named could not be opened.
    To(std::io::Result<Option<Box<Store>>>),
}

impl Stats {
    /// Starts from what the stats file and the query log directory saved.
    pub(super) fn open(
        persist: PersistOpts,
        log_cap: usize,
        retention_secs: u64,
        opts: &RecorderOpts,
        collector: mpsc::SyncSender<CollectorEvent>,
    ) -> Self {
        let metrics = Arc::new(Metrics::default());
        metrics.set_history_retention(opts.stats_retention_secs);
        let retention_ms = Arc::new(AtomicU64::new(retention_secs.saturating_mul(1000)));
        let mut top = TopCounters::default();
        let unread = Mutex::new(None);
        if let Some(path) = &persist.stats_file {
            let loaded = crate::persist::load_stats(path, &metrics, &mut top, opts.anonymize);
            if let Err(error) = loaded {
                mark_unread(&unread, path, &error);
            }
        }
        let (recent, store) = match &persist.querylog_store {
            Some(opts) => match open_store(opts) {
                Ok(store) => {
                    let retention_ms = retention_ms.load(Ordering::Relaxed);
                    let recent = initial_log(&store, log_cap.max(1), retention_ms);
                    (recent, Some(store))
                }
                Err(error) => {
                    warn_store_unusable(opts, &error);
                    (RecentLog::default(), None)
                }
            },
            None => (RecentLog::default(), None),
        };
        let mut disk = None;
        if let (Some(store), Some(opts)) = (store, &persist.querylog_store) {
            match DiskLog::start(
                store,
                persist.flush_secs,
                metrics.clone(),
                writer::waiting(),
            ) {
                Ok(writer) => disk = Some(Arc::new(writer)),
                Err(error) => warn_store_unusable(opts, &error),
            }
        }
        Stats {
            metrics,
            recent: Arc::new(Mutex::new(recent)),
            arrived: Arc::default(),
            top: Arc::new(Mutex::new(top)),
            retention_ms,
            anonymize: Arc::new(AnonymizeState::new(opts.anonymize)),
            persist: Arc::new(RwLock::new(persist)),
            unread: Arc::new(unread),
            handover: Arc::default(),
            collector,
            disk: Arc::new(Mutex::new(disk)),
        }
    }

    /// Newest first.
    pub fn recent(&self, limit: usize) -> Vec<QueryEvent> {
        let cutoff = self.cutoff_us();
        let copied = {
            let recent = self.recent.lock_recover();
            let newest = recent.iter_from(recent.len().saturating_sub(limit));
            CopiedRecords::of(newest.filter(|(_, record)| record.ts_us() >= cutoff))
        };
        let mut events: Vec<QueryEvent> = copied.events().collect();
        events.reverse();
        events
    }

    /// A page of logged queries matching `query`, newest first, as JSON. Searches the query log
    /// directory while it is open, and the recent log otherwise.
    pub(crate) fn search_json(&self, query: &LogQuery, limit: usize) -> String {
        // Segments are deleted whole, so the directory can still hold records past retention.
        let query = &LogQuery {
            since_us: query.since_us.max(Some(self.cutoff_us())),
            ..query.clone()
        };
        let mut hits = Hits::default();
        let disk = self.disk.lock_recover().clone();
        let (scan, stored_bytes) = match disk {
            Some(disk) => {
                let catalog = disk.catalog();
                let scan = search(&catalog, query, limit, SEARCH_BUDGET, &mut hits);
                (scan, catalog.bytes())
            }
            None => (self.search_recent(query, limit, &mut hits), 0),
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
            stored_bytes,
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

    /// How often the stats file is saved, if one is named.
    pub(super) fn save_period(&self) -> Option<Duration> {
        let persist = self
            .persist
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let period = Duration::from_secs(persist.flush_secs.max(1));
        persist.stats_file.is_some().then_some(period)
    }

    /// Deletes every logged query, in memory and on disk, and gives the ID they were all numbered
    /// below.
    pub fn clear_queries(&self) -> std::io::Result<u64> {
        let gone = || std::io::Error::other(COLLECTOR_GONE);
        let (reply, done) = mpsc::sync_channel(1);
        self.collector
            .send(CollectorEvent::Clear(reply))
            .map_err(|_| gone())?;
        done.recv().map_err(|_| gone())?
    }

    /// Counts what is still queued, syncs the query log and writes the stats file. Fails while the
    /// settings name a store that is not open.
    pub fn flush_persisted(&self) -> std::io::Result<()> {
        let persist = self.persist_opts();
        let open = self.disk.lock_recover().is_some();
        if let Some(store) = persist.querylog_store.as_ref().filter(|_| !open) {
            if !store.optional {
                return Err(std::io::Error::other(format!(
                    "the query log directory {} cannot be used",
                    store.dir.display()
                )));
            }
        }
        if persist.stats_file.is_none() && !open {
            return Ok(());
        }
        let gone = || std::io::Error::other(COLLECTOR_GONE);
        let (reply, done) = mpsc::sync_channel(1);
        self.collector
            .send(CollectorEvent::Save(reply))
            .map_err(|_| gone())?;
        done.recv()
            .map_err(|_| gone())?
            .map_err(std::io::Error::other)
    }

    /// Writes the stats file at `path`, with `counted` as what the shards counted. One whose counts
    /// are not all in memory yet is read and added first; while it still cannot be, it is left as
    /// it is. Only the collector saves, so the totals and the top lists hold the same queries.
    pub(super) fn save_file(&self, path: &Path, counted: Totals) -> std::io::Result<()> {
        let mut unread = self.unread.lock_recover();
        if let Some(pending) = unread.as_ref().filter(|pending| pending.path == path) {
            if let Some(saved) = crate::persist::read_stats(path)? {
                let top = &mut self.top.lock_recover();
                let masked = self.anonymize.load();
                pending
                    .beyond_memory(saved)
                    .add_to(&self.metrics, top, masked);
            }
            *unread = None;
        }
        drop(unread);
        let totals = self.metrics.total_of(counted);
        let handover = self.handover.get().copied();
        crate::persist::save_stats(path, totals, &self.top.lock_recover(), handover)
    }

    /// Writes the stats file the settings name, if any, as `save_file` does.
    pub(super) fn save_named(
        &self,
        counted: Totals,
        warnings: &mut PersistWarnings,
    ) -> std::io::Result<()> {
        let path = self
            .persist
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .stats_file
            .clone();
        match path {
            Some(path) => flush_stats(self, &path, counted, warnings),
            None => Ok(()),
        }
    }

    /// Moves persistence to `next` as [`Self::prepare_persist`] and [`Self::commit_persist`] do.
    pub fn reconfigure_persist(&self, next: PersistOpts) -> std::io::Result<()> {
        let change = self.prepare_persist(next)?;
        self.commit_persist(change);
        Ok(())
    }

    /// Does what can fail in moving persistence to `next`, and changes nothing yet: opens a store
    /// it names, and checks that a stats file it newly names can be written. A store marked
    /// optional, or a stats file that could not be read, does not fail it.
    pub fn prepare_persist(&self, next: PersistOpts) -> std::io::Result<PersistChange> {
        let from = self.persist_opts();
        let named = next
            .stats_file
            .as_deref()
            .filter(|_| from.stats_file != next.stats_file);
        if let Some(path) = named {
            let unread = self.unread.lock_recover();
            if unread.as_ref().is_none_or(|pending| pending.path != path) {
                crate::persist::check_writable(path)?;
            }
        }
        let store = self.reopen(&from, &next)?;
        Ok(PersistChange { from, next, store })
    }

    /// What becomes of the store in moving persistence from `from` to `next`.
    fn reopen(&self, from: &PersistOpts, next: &PersistOpts) -> std::io::Result<Reopen> {
        let open = self.disk.lock_recover().is_some();
        let same_dir = match (&from.querylog_store, &next.querylog_store) {
            (Some(from), Some(next)) => from.dir == next.dir,
            _ => false,
        };
        if open && same_dir || !open && next.querylog_store.is_none() {
            return Ok(Reopen::Keep);
        }
        let Some(opts) = &next.querylog_store else {
            return Ok(Reopen::To(Ok(None)));
        };
        match open_store(opts) {
            Ok(store) => Ok(Reopen::To(Ok(Some(Box::new(store))))),
            Err(error) if opts.optional => Ok(Reopen::To(Err(error))),
            Err(error) => Err(error),
        }
    }

    /// Puts a prepared change in place. One prepared from settings that changed since is dropped,
    /// as what it checked may no longer hold. The stats file given up gets the last state.
    pub fn commit_persist(&self, change: PersistChange) {
        let PersistChange { from, next, store } = change;
        let mut persist = self.persist.write().unwrap_or_else(PoisonError::into_inner);
        if *persist != from {
            onetdns_core::warn!(
                event = "stats.persist_change_dropped",
                "Did not apply the statistics storage settings: they changed while being applied"
            );
            return;
        }
        match store {
            Reopen::Keep => {
                let disk = self.disk.lock_recover();
                if let (Some(disk), Some(opts)) = (disk.as_ref(), &next.querylog_store) {
                    disk.set_limits(opts.limits());
                    disk.set_flush_secs(next.flush_secs);
                }
            }
            Reopen::To(store) => {
                let started = store.and_then(|store| {
                    let started = store.map(|store| self.start_writer(*store, next.flush_secs));
                    started.transpose()
                });
                if let (Err(error), Some(opts)) = (&started, &next.querylog_store) {
                    warn_store_unusable(opts, error);
                }
                self.switch_store(started.ok().flatten());
            }
        }
        persist.querylog_store.clone_from(&next.querylog_store);
        persist.flush_secs = next.flush_secs;
        drop(persist);
        if from.stats_file != next.stats_file {
            self.move_file(next.stats_file);
        }
        // A full queue means the collector already has work and reads the new period on its next
        // loop.
        let _ = self.collector.try_send(CollectorEvent::Ready);
    }

    /// Moves the stats file to `next` on the collector. With the collector gone, nothing saves any
    /// more, so only the setting changes.
    fn move_file(&self, next: Option<PathBuf>) {
        let (reply, done) = mpsc::sync_channel(1);
        let moved = self
            .collector
            .send(CollectorEvent::MoveFile(next.clone(), reply))
            .is_ok()
            && done.recv().is_ok();
        if !moved {
            self.persist
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .stats_file = next;
        }
    }

    /// Moves the stats file to `next`, with `counted` as what the shards counted: the file given
    /// up gets the last state, and `next` the same.
    pub(super) fn move_file_at(
        &self,
        counted: Totals,
        next: Option<PathBuf>,
        warnings: &mut PersistWarnings,
    ) -> std::io::Result<()> {
        let previous = std::mem::replace(
            &mut self
                .persist
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .stats_file,
            next.clone(),
        );
        if let Some(path) = previous {
            if let Err(error) = self.save_file(&path, counted) {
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
        match next {
            Some(path) => flush_stats(self, &path, counted, warnings),
            None => Ok(()),
        }
    }

    /// Gives the stats file up to a successor, with `counted` as what the shards counted, and
    /// returns the totals handed over. The file gets the last state; taking it back adds only what
    /// it holds beyond what was handed over, which a successor saves with its own. A file this
    /// process has not read goes over as such, with a mark for the successor's saves that stays the
    /// same each time it goes over.
    pub(super) fn release_file(
        &self,
        counted: Totals,
        warnings: &mut PersistWarnings,
    ) -> (Totals, Option<UnreadStats>) {
        let path = self
            .persist
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .stats_file
            .take();
        if let Some(path) = &path {
            let _ = flush_stats(self, path, counted, warnings);
        }
        // Read after the save, so the file holds no count past these.
        let totals = self.metrics.total_of(counted);
        let Some(path) = path else {
            return (totals, None);
        };
        let handed = SavedStats::of(totals, &self.top.lock_recover());
        let mut unread = self.unread.lock_recover();
        match unread.as_mut().filter(|pending| pending.path == path) {
            Some(pending) => {
                let handover = match &pending.handed {
                    Some((handover, _)) => *handover,
                    None => u64::from_ne_bytes(onetdns_core::random_array()),
                };
                pending.handed = Some((handover, handed));
                let read = pending.base.is_some();
                (
                    totals,
                    Some(UnreadStats {
                        path,
                        handover,
                        read,
                    }),
                )
            }
            // A successor writes over it, so taking it back adds what it saved.
            None => {
                *unread = Some(Unread {
                    path,
                    base: Some(handed),
                    handed: None,
                });
                (totals, None)
            }
        }
    }

    /// Keeps the query log records trimmed from memory until a store opens, for a successor that
    /// serves before its predecessor releases the store.
    pub fn hold_for_store(&self) {
        let mut recent = self.recent.lock_recover();
        let from = recent.next_id();
        recent.hold_from(from, &self.metrics, &writer::waiting());
    }

    /// Starts the writer for `store`, which it gives with the ID the store numbers on from.
    fn start_writer(&self, store: Store, flush_secs: u64) -> std::io::Result<(DiskLog, u64)> {
        let base = store.next_id();
        let disk = DiskLog::start(store, flush_secs, self.metrics.clone(), writer::waiting())?;
        Ok((disk, base))
    }

    /// Closes the open store for `started`, a writer and the ID its store numbers on from. What is
    /// logged meanwhile waits in memory for it.
    fn switch_store(&self, started: Option<(DiskLog, u64)>) {
        if started.is_some() {
            self.hold_for_store();
        }
        self.close_store();
        match started {
            Some((disk, base)) => self.take_over(disk, base),
            // With no store open, nothing will take what was held.
            None => self.recent.lock_recover().drop_hold(),
        }
    }

    /// Makes `disk`, whose store numbers on from `base`, the one records go to and searches read,
    /// and writes it the records in memory it does not have. When anonymization is on, the store
    /// masks what it holds that is not masked yet.
    fn take_over(&self, disk: DiskLog, base: u64) {
        let mut recent = self.recent.lock_recover();
        if !continues(&recent, &disk.catalog(), base) {
            // Another store's numbers: it takes all memory holds, numbered after its own.
            recent.renumber_from(base);
        }
        // Records in memory are already masked when anonymization is on.
        let masked = self.anonymize.load();
        if let Some(prefixes) = masked {
            disk.mask(prefixes);
        }
        recent.release(base, |id, record| disk.push(id, record.bytes(), 1, masked));
        recent.advance_to(base);
        *self.disk.lock_recover() = Some(Arc::new(disk));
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
    }

    /// Replays what was missed after `last` first, or the whole ring without one. If some of that
    /// is already gone, it says so; skipping silently, the subscriber would not know anything was
    /// lost.
    pub(crate) fn subscribe_after(&self, last: Option<LastRead>) -> QuerySubscription {
        QuerySubscription::after(self, last)
    }

    /// Logged queries older than this have expired; 0 while they are kept however old.
    pub(super) fn cutoff_us(&self) -> u64 {
        retention_cutoff_us(self.retention_ms.load(Ordering::Acquire))
    }

    pub fn top(&self, n: usize) -> TopLists {
        self.top.lock_recover().lists(n)
    }
}

/// Notes in `unread` that the stats file at `path` could not be read, so that saves leave it.
pub(super) fn mark_unread(unread: &Mutex<Option<Unread>>, path: &Path, error: &std::io::Error) {
    onetdns_core::warn!(
        event = "stats.restore_read_failed",
        path = %path.display(),
        %error,
        "Could not read the existing statistics file; it is not saved over until it can be read"
    );
    *unread.lock_recover() = Some(Unread {
        path: path.to_path_buf(),
        base: None,
        handed: None,
    });
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/stats.rs"]
mod tests;
