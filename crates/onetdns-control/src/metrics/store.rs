//! Opening the on-disk query log, and filling the recent log from it.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_core::{unix_now_ms, unix_now_us, SnapshotCell};

use super::event::{events, recent_from_events, QueryEvent};
use super::retention_cutoff_us;
use crate::querylog::recent::RecentLog;
use crate::querylog::record::RecordView;
use crate::querylog::store::{search, Catalog, Hits, Limits, Store};
use crate::querylog::LogQuery;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreOpts {
    pub dir: PathBuf,
    pub max_bytes: u64,
    /// If the directory cannot be opened, warn and run without it.
    pub optional: bool,
    /// A query log file a released version saved. A process that finds the directory empty when it
    /// starts takes the file in and removes it.
    pub import: Option<PathBuf>,
}

pub(super) fn open_store(
    opts: &StoreOpts,
    catalog: &Arc<SnapshotCell<Catalog>>,
    retention_ms: &AtomicU64,
) -> std::io::Result<Store> {
    let limits = Limits {
        max_bytes: opts.max_bytes,
        retention_us: retention_ms.load(Ordering::Relaxed).saturating_mul(1_000),
    };
    let (store, problems) = Store::open(&opts.dir, limits, catalog.clone())?;
    for problem in problems {
        onetdns_core::warn!(event = "querylog.segment_unreadable", %problem, "Skipping an unreadable query log segment; it is left in place");
    }
    Ok(store)
}

pub(super) fn warn_store_unusable(opts: &StoreOpts, error: &std::io::Error) {
    onetdns_core::warn!(
        event = "querylog.store_unusable",
        dir = %opts.dir.display(),
        %error,
        "Could not open the query log directory; queries are not saved to disk"
    );
}

/// Fills the ring from the store at start. An empty store first takes in `opts.import`.
pub(super) fn initial_log(
    mut store: Store,
    catalog: &SnapshotCell<Catalog>,
    opts: &StoreOpts,
    log_cap: usize,
    retention_ms: u64,
) -> (RecentLog, Store) {
    let import = opts.import.as_deref();
    let mut recent = if store.next_id() == 0 {
        import.map_or_else(RecentLog::default, |path| {
            import_file(&mut store, path, log_cap, retention_ms)
        })
    } else {
        if let Some(path) = import.filter(|path| path.exists()) {
            onetdns_core::info!(event = "querylog.import_skipped", path = %path.display(), "The query log directory already holds records, so the saved query log file is not imported; it stays in place");
        }
        newest(catalog, log_cap, retention_ms)
    };
    recent.advance_to(store.next_id());
    (recent, store)
}

/// Copies the file into the empty store and removes it once the store has synced it. A file that
/// cannot be read whole stays in place.
fn import_file(store: &mut Store, path: &Path, log_cap: usize, retention_ms: u64) -> RecentLog {
    let Some(mut saved) =
        crate::persist::read_querylog_file(path, log_cap, retention_ms, unix_now_ms())
    else {
        return RecentLog::default();
    };
    crate::persist::number_events(&mut saved);
    let recent = recent_from_events(&saved);
    let copied = store
        .update_mask_marker(None)
        .and_then(|()| append_runs(store, &recent))
        .and_then(|()| store.sync());
    if let Err(error) = copied {
        onetdns_core::warn!(event = "querylog.import_failed", path = %path.display(), %error, "Could not copy the saved query log file into the query log directory; it stays in place");
    } else if let Err(error) = std::fs::remove_file(path) {
        onetdns_core::warn!(event = "querylog.import_not_removed", path = %path.display(), %error, "Copied the saved query log file into the query log directory but could not remove it");
    } else {
        onetdns_core::info!(event = "querylog.imported", path = %path.display(), records = saved.len(), "Moved the saved query log file into the query log directory");
    }
    recent
}

/// Appends the ring's records, one append per run of consecutive IDs.
fn append_runs(store: &mut Store, recent: &RecentLog) -> std::io::Result<()> {
    let mut run = Vec::new();
    let mut run_first = 0;
    let mut run_count = 0u32;
    let mut ids = recent
        .iter()
        .map(|(id, record)| (id, record.bytes()))
        .peekable();
    while let Some((id, bytes)) = ids.next() {
        if run_count == 0 {
            run_first = id;
        }
        run.extend_from_slice(bytes);
        run_count += 1;
        if ids.peek().is_none_or(|(next, _)| *next != id + 1) {
            store.append(run_first, &run, run_count, unix_now_us())?;
            run.clear();
            run_count = 0;
        }
    }
    Ok(())
}

/// The store's newest `log_cap` records, oldest first.
fn newest(catalog: &SnapshotCell<Catalog>, log_cap: usize, retention_ms: u64) -> RecentLog {
    let mut hits = Hits::default();
    search(
        &catalog.load(),
        &LogQuery::default(),
        log_cap,
        u64::MAX,
        &mut hits,
    );
    let mut newest: Vec<(u64, RecordView<'_>)> = hits.iter().collect();
    newest.reverse();
    let mut recent = RecentLog::default();
    for (id, record) in newest {
        recent.push(id, record.bytes(), 1);
    }
    recent.trim(log_cap, retention_cutoff_us(retention_ms));
    recent
}

/// The newest `log_cap` records a predecessor left in the store, and the ID after its last, for a
/// successor it handed nothing. None when the store cannot be opened; opening it again to write
/// reports why.
pub(super) fn saved_log(
    opts: &StoreOpts,
    log_cap: usize,
    retention_ms: u64,
) -> Option<(VecDeque<QueryEvent>, u64)> {
    let catalog = Catalog::cell();
    let store = open_store(opts, &catalog, &AtomicU64::new(retention_ms)).ok()?;
    let recent = newest(&catalog, log_cap, retention_ms);
    Some((events(&recent).collect(), store.next_id()))
}

#[cfg(test)]
mod tests;
