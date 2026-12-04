//! The read handle: recent queries, search, top lists, subscriptions, and where the log is saved.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};

use onetdns_core::{MutexExt, SnapshotCell};

use super::anonymize::AnonymizeState;
use super::event::{events, QueryEvent};
use super::now_ms;
use super::recorder::RecorderOpts;
use super::save::PersistOpts;
use super::store::{initial_log, open_store, warn_store_unusable, StoreOpts};
use super::subscription::{CopiedRecords, QuerySubscription};
use super::top::{TopCounters, TopLists};
use super::totals::Metrics;
use crate::querylog::recent::RecentLog;
use crate::querylog::store::{search, Catalog, Hits, Scan, Store};
use crate::querylog::writer::DiskLog;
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

    /// Disk writer while the store is open. Lock after `recent`; clone out before blocking calls.
    pub(super) disk: Arc<Mutex<Option<Arc<DiskLog>>>>,

    /// Store contents for search; empty while closed.
    pub(super) catalog: Arc<SnapshotCell<Catalog>>,
}

impl Stats {
    /// Starts from what the stats and query log files saved, with the query log directory open.
    pub(super) fn open(
        persist: PersistOpts,
        log_cap: usize,
        retention_secs: u64,
        opts: &RecorderOpts,
    ) -> Self {
        let metrics = Arc::new(Metrics::default());
        metrics.set_history_retention(opts.stats_retention_secs);
        let retention_ms = Arc::new(AtomicU64::new(retention_secs.saturating_mul(1000)));
        let mut saved = VecDeque::new();
        if let Some(path) = &persist.querylog_file {
            saved = crate::persist::load_querylog(
                path,
                log_cap,
                retention_ms.load(Ordering::Relaxed),
                now_ms(),
            );
        }
        let mut top = TopCounters::default();
        if let Some(path) = &persist.stats_file {
            crate::persist::load_stats(path, &metrics, &mut top);
        }
        crate::persist::number_events(&mut saved);
        let catalog = Catalog::cell();
        let store = persist.querylog_store.as_ref().and_then(|opts| {
            open_store(opts, &catalog, &retention_ms)
                .map_err(|error| warn_store_unusable(opts, &error))
                .ok()
        });
        let (recent, store) = initial_log(
            store,
            &catalog,
            &saved,
            log_cap.max(1),
            retention_ms.load(Ordering::Relaxed),
        );
        drop(saved);
        metrics.reset_history_baseline();
        let mut disk = None;
        if let (Some(store), Some(opts)) = (store, &persist.querylog_store) {
            match DiskLog::start(
                store,
                opts.max_bytes,
                persist.flush_secs,
                retention_ms.clone(),
                metrics.clone(),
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

    /// If deleting on disk fails, memory is kept too; clearing only one would bring back records
    /// thought deleted at restart.
    pub fn clear_recent(&self) -> std::io::Result<()> {
        let querylog_file = self
            .persist
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .querylog_file
            .clone();
        let disk = self.disk.lock_recover().clone();
        if let Some(disk) = disk {
            disk.clear()?;
        }
        let mut recent = self.recent.lock_recover();
        if let Some(path) = querylog_file.as_deref() {
            crate::persist::save_querylog(path, std::iter::empty())?;
        }
        recent.clear();
        Ok(())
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
        if let Some(path) = persist.querylog_file.as_deref() {
            let recent = self.recent.lock_recover();
            crate::persist::save_querylog(path, events(&recent))?;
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

        let querylog_path_changed = current.querylog_file != persist.querylog_file;
        if querylog_path_changed {
            if let Some(path) = current.querylog_file.as_deref() {
                let recent = self.recent.lock_recover();
                if let Err(error) = crate::persist::save_querylog(path, events(&recent)) {
                    self.metrics
                        .persist_failures
                        .fetch_add(1, Ordering::Relaxed);
                    onetdns_core::warn!(
                        event = "querylog.previous_path_final_flush_failed",
                        path = %path.display(),
                        %error,
                        "Could not save the final state to the old query log file; switching to the new configuration anyway"
                    );
                }
            }
            if let Some(path) = persist.querylog_file.as_deref() {
                let recent = self.recent.lock_recover();
                crate::persist::save_querylog(path, events(&recent))?;
            }
        }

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
        Ok(())
    }

    /// Keeps the query log records trimmed from memory until a store opens, for a successor that
    /// serves before its predecessor releases the store.
    pub fn hold_for_store(&self) {
        let mut recent = self.recent.lock_recover();
        let from = recent.next_id();
        recent.hold_from(from, &self.metrics);
    }

    /// Reopens the store only when its directory changes. What is logged while none is open
    /// waits for the next one.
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
        if next.querylog_store.is_some() {
            self.hold_for_store();
        }
        self.close_store();
        let opened = match &next.querylog_store {
            None => Ok(()),
            Some(opts) => match open_store(opts, &self.catalog, &self.retention_ms) {
                Ok(store) => self.start_store(store, opts, next.flush_secs),
                Err(error) if opts.optional => {
                    warn_store_unusable(opts, &error);
                    Ok(())
                }
                Err(error) => Err(error),
            },
        };
        // With no store open, nothing will take what was held.
        if self.disk.lock_recover().is_none() {
            self.recent.lock_recover().drop_hold();
        }
        opened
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
        )?;
        let mut recent = self.recent.lock_recover();
        // Records in memory are already masked when anonymization is on.
        let masked = self.anonymize.load();
        recent.release(base, |id, record| disk.catch_up(id, record.bytes(), masked));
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
