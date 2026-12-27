//! The read handle: recent queries, search, top lists, subscriptions, and where the log is saved.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, RwLock};
use std::time::Duration;

use onetdns_core::{MutexExt, SnapshotCell};

use super::anonymize::AnonymizeState;
use super::collector::CollectorEvent;
use super::event::QueryEvent;
use super::recorder::RecorderOpts;
use super::save::PersistOpts;
use super::store::{initial_log, open_store, warn_store_unusable, StoreOpts};
use super::subscription::{CopiedRecords, QuerySubscription};
use super::top::{TopCounters, TopLists};
use super::totals::Metrics;
use crate::querylog::recent::RecentLog;
use crate::querylog::store::{search, Catalog, Hits, Scan, Store};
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
    /// Told when `persist` changes, as it schedules the saves.
    collector: mpsc::SyncSender<CollectorEvent>,

    /// Disk writer while the store is open. Lock after `recent`; clone out before blocking calls.
    pub(super) disk: Arc<Mutex<Option<Arc<DiskLog>>>>,

    /// Store contents for search; empty while closed.
    pub(super) catalog: Arc<SnapshotCell<Catalog>>,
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
        if let Some(path) = &persist.stats_file {
            crate::persist::load_stats(path, &metrics, &mut top);
        }
        let catalog = Catalog::cell();
        let (recent, store) = match &persist.querylog_store {
            Some(opts) => match open_store(opts, &catalog, &retention_ms) {
                Ok(store) => {
                    let retention_ms = retention_ms.load(Ordering::Relaxed);
                    let recent = initial_log(&store, &catalog, log_cap.max(1), retention_ms);
                    (recent, Some(store))
                }
                Err(error) => {
                    warn_store_unusable(opts, &error);
                    (RecentLog::default(), None)
                }
            },
            None => (RecentLog::default(), None),
        };
        metrics.reset_history_baseline();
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
            collector,
            disk: Arc::new(Mutex::new(disk)),
            catalog,
        }
    }

    /// Newest first.
    pub fn recent(&self, limit: usize) -> Vec<QueryEvent> {
        let copied = {
            let recent = self.recent.lock_recover();
            CopiedRecords::of(recent.iter_from(recent.len().saturating_sub(limit)))
        };
        let mut events: Vec<QueryEvent> = copied.events().collect();
        events.reverse();
        events
    }

    /// A page of logged queries matching `query`, newest first, as JSON. Searches the query log
    /// directory while it is open, and the recent log otherwise.
    pub(crate) fn search_json(&self, query: &LogQuery, limit: usize) -> String {
        let mut hits = Hits::default();
        let open = self.disk.lock_recover().is_some();
        let catalog = self.catalog.load();
        let scan = if open {
            search(&catalog, query, limit, SEARCH_BUDGET, &mut hits)
        } else {
            self.search_recent(query, limit, &mut hits)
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
            catalog.bytes(),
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
    /// below. If deleting on disk fails, memory is kept too; clearing only one would bring back
    /// records thought deleted at restart.
    pub fn clear_queries(&self) -> std::io::Result<u64> {
        let before = self.recent.lock_recover().next_id();
        let disk = self.disk.lock_recover().clone();
        if let Some(disk) = disk {
            disk.clear()?;
        }
        self.recent.lock_recover().clear();
        Ok(before)
    }

    pub fn flush_persisted(&self) -> std::io::Result<()> {
        let persist = self.persist_opts();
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
            let top = self.top.lock_recover();
            crate::persist::save_stats(path, &self.metrics, &top)?;
        }
        Ok(())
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

        let stats_path_changed = current.stats_file != persist.stats_file;
        if stats_path_changed {
            if let Some(path) = current.stats_file.as_deref() {
                let top = self.top.lock_recover();
                if let Err(error) = crate::persist::save_stats(path, &self.metrics, &top) {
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
                let top = self.top.lock_recover();
                crate::persist::save_stats(path, &self.metrics, &top)?;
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

    /// Reopens the store only when its directory changes. The new store opens before the old one
    /// closes, so one that cannot open leaves the old one writing, as the unchanged configuration
    /// says. What is logged while none is open waits for the next one.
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
        let opened = match &next.querylog_store {
            None => None,
            Some(opts) => match open_store(opts, &self.catalog, &self.retention_ms) {
                Ok(store) => Some((store, opts)),
                Err(error) if opts.optional => {
                    warn_store_unusable(opts, &error);
                    None
                }
                Err(error) => return Err(error),
            },
        };
        if opened.is_some() {
            self.hold_for_store();
        }
        self.close_store();
        let started = opened.map_or(Ok(()), |(store, opts)| {
            // Closing the old store emptied the catalog.
            store.publish();
            self.start_store(store, opts, next.flush_secs)
        });
        // With no store open, nothing will take what was held.
        if self.disk.lock_recover().is_none() {
            self.recent.lock_recover().drop_hold();
        }
        started
    }

    /// Starts the writer, which first writes the records in memory the store does not have.
    fn start_store(&self, store: Store, opts: &StoreOpts, flush_secs: u64) -> std::io::Result<()> {
        let base = store.next_id();
        let disk = DiskLog::start(
            store,
            opts.max_bytes,
            flush_secs,
            self.retention_ms.clone(),
            self.metrics.clone(),
            writer::waiting(),
        )?;
        let mut recent = self.recent.lock_recover();
        // Records in memory are already masked when anonymization is on.
        let masked = self.anonymize.load();
        recent.release(base, |id, record| disk.push(id, record.bytes(), 1, masked));
        recent.advance_to(base);
        *self.disk.lock_recover() = Some(Arc::new(disk));
        Ok(())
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
        self.catalog.store(Arc::new(Catalog::default()));
    }

    /// Replays what was missed after `last_id` first, or the whole ring without one. If some of
    /// that is already gone, it says so; skipping silently, the subscriber would not know anything
    /// was lost.
    pub fn subscribe_after(&self, last_id: Option<u64>) -> QuerySubscription {
        QuerySubscription::after(&self.recent, &self.arrived, &self.metrics, last_id)
    }

    pub fn top(&self, n: usize) -> TopLists {
        self.top.lock_recover().lists(n)
    }
}

#[cfg(test)]
mod tests;
