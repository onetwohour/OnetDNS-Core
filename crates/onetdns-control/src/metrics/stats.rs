//! The read handle: recent queries, search, top lists, subscriptions, and where the log is saved.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, PoisonError, RwLock};
use std::time::Duration;

use onetdns_core::MutexExt;

use super::anonymize::AnonymizeState;
use super::collector::CollectorEvent;
use super::event::QueryEvent;
use super::recorder::{RecorderOpts, COLLECTOR_GONE};
use super::retention_cutoff_us;
use super::save::{flush_stats, PersistOpts, PersistWarnings};
use super::store::{continues, initial_log, open_store, warn_store_unusable, StoreOpts};
use super::subscription::{CopiedRecords, QuerySubscription};
use super::top::{TopCounters, TopLists};
use super::totals::Metrics;
use crate::querylog::recent::RecentLog;
use crate::querylog::store::{search, Hits, Scan};
use crate::querylog::writer::{self, DiskLog};
use crate::querylog::LogQuery;

/// Most one search reads from disk; past it, the page ends early with a cursor.
const SEARCH_BUDGET: u64 = 32 << 20;

#[derive(Clone)]
/// Read-side handle for the dashboard.
pub struct Stats {
    pub metrics: Arc<Metrics>,
    pub(crate) recent: Arc<Mutex<RecentLog>>,
    /// Signalled when records reach `recent`; waited on with its lock.
    pub(super) arrived: Arc<Condvar>,
    pub top: Arc<Mutex<TopCounters>>,

    pub(super) retention_ms: Arc<AtomicU64>,

    pub(super) anonymize: Arc<AnonymizeState>,

    persist: Arc<RwLock<PersistOpts>>,
    /// A stats file that was there but could not be read to add what it saved. It is not written
    /// until a save reads it.
    pub(super) unread: Arc<Mutex<Option<PathBuf>>>,
    /// Told when `persist` changes, as it schedules the saves.
    collector: mpsc::SyncSender<CollectorEvent>,

    /// Disk writer while the store is open, whose store searches read. Lock after `recent`; clone
    /// out before blocking calls.
    pub(super) disk: Arc<Mutex<Option<Arc<DiskLog>>>>,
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
            if let Err(error) = crate::persist::load_stats(path, &metrics, &mut top, opts.anonymize)
            {
                mark_unread(&unread, path, &error);
            }
        }
        let (recent, store) = match &persist.querylog_store {
            Some(opts) => match open_store(opts, &retention_ms) {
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
                opts.max_bytes,
                persist.flush_secs,
                retention_ms.clone(),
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

    /// Syncs the query log and writes the stats file, holding the settings as `save_named` does.
    pub fn flush_persisted(&self) -> std::io::Result<()> {
        let persist = self.persist.read().unwrap_or_else(PoisonError::into_inner);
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
        if let Some(path) = persist.stats_file.as_deref() {
            self.save_file(path)?;
        }
        Ok(())
    }

    /// Writes the stats file at `path`. One that could not be read to add what it saved is read
    /// and added first; while it still cannot be, it is left as it is.
    pub(super) fn save_file(&self, path: &Path) -> std::io::Result<()> {
        let mut unread = self.unread.lock_recover();
        if unread.as_deref() == Some(path) {
            crate::persist::load_stats(
                path,
                &self.metrics,
                &mut self.top.lock_recover(),
                self.anonymize.load(),
            )?;
            *unread = None;
        }
        drop(unread);
        crate::persist::save_stats(path, &self.metrics, &self.top.lock_recover())
    }

    /// Writes the stats file the settings name, if any. The settings stay as they are until it is
    /// written, so no save lands after a change that gives the file up, as to a successor.
    pub(super) fn save_named(&self, warnings: &mut PersistWarnings) -> std::io::Result<()> {
        let persist = self.persist.read().unwrap_or_else(PoisonError::into_inner);
        let Some(path) = persist.stats_file.as_deref() else {
            return Ok(());
        };
        flush_stats(self, path, warnings)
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
        // The store's options are recorded once it uses them, so that going back to the previous
        // options after the stats file below fails puts the store back too.
        current_guard.querylog_store = persist.querylog_store.clone();
        current_guard.flush_secs = persist.flush_secs;

        let stats_path_changed = current.stats_file != persist.stats_file;
        if stats_path_changed {
            if let Some(path) = current.stats_file.as_deref() {
                if let Err(error) = self.save_file(path) {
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
                // One that cannot be read yet is left to the saves to come; it does not make the
                // settings unusable.
                if let Err(error) = self.save_file(path) {
                    if self.unread.lock_recover().as_deref() != Some(path) {
                        return Err(error);
                    }
                }
            }
        }
        *current_guard = persist;
        drop(current_guard);
        // A full queue means the collector already has work and reads the new period on its next
        // loop.
        let _ = self.collector.try_send(CollectorEvent::Ready);
        Ok(())
    }

    /// Keeps the query log records trimmed from memory until a store opens, for a successor that
    /// serves before its predecessor releases the store.
    pub fn hold_for_store(&self) {
        let mut recent = self.recent.lock_recover();
        let from = recent.next_id();
        recent.hold_from(from, &self.metrics, &writer::waiting());
    }

    /// Reopens the store only when its directory changes. The new store opens and its writer starts
    /// before the old one closes, so one that cannot leaves the old one writing, as the unchanged
    /// configuration says. What is logged while none is open waits for the next one.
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
        let started = match &next.querylog_store {
            None => None,
            Some(opts) => match self.start_writer(opts, next.flush_secs) {
                Ok(started) => Some(started),
                Err(error) if opts.optional => {
                    warn_store_unusable(opts, &error);
                    None
                }
                Err(error) => return Err(error),
            },
        };
        if started.is_some() {
            self.hold_for_store();
        }
        self.close_store();
        match started {
            Some((disk, base)) => self.take_over(disk, base),
            // With no store open, nothing will take what was held.
            None => self.recent.lock_recover().drop_hold(),
        }
        Ok(())
    }

    /// Opens the store `opts` names and starts its writer, which it gives with the store's next ID.
    fn start_writer(&self, opts: &StoreOpts, flush_secs: u64) -> std::io::Result<(DiskLog, u64)> {
        let store = open_store(opts, &self.retention_ms)?;
        let base = store.next_id();
        let disk = DiskLog::start(
            store,
            opts.max_bytes,
            flush_secs,
            self.retention_ms.clone(),
            self.metrics.clone(),
            writer::waiting(),
        )?;
        Ok((disk, base))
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

    /// Replays what was missed after `last_id` first, or the whole ring without one. If some of
    /// that is already gone, it says so; skipping silently, the subscriber would not know anything
    /// was lost.
    pub fn subscribe_after(&self, last_id: Option<u64>) -> QuerySubscription {
        QuerySubscription::after(self, last_id)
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
pub(super) fn mark_unread(unread: &Mutex<Option<PathBuf>>, path: &Path, error: &std::io::Error) {
    onetdns_core::warn!(
        event = "stats.restore_read_failed",
        path = %path.display(),
        %error,
        "Could not read the existing statistics file; it is not saved over until it can be read"
    );
    *unread.lock_recover() = Some(path.to_path_buf());
}

#[cfg(test)]
mod tests;
