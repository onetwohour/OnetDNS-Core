//! Opening the on-disk query log, and filling the recent log from it.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_core::SnapshotCell;

use super::event::{events, QueryEvent};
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

/// Fills the ring from the store at start.
pub(super) fn initial_log(
    store: &Store,
    catalog: &SnapshotCell<Catalog>,
    log_cap: usize,
    retention_ms: u64,
) -> RecentLog {
    let mut recent = newest(catalog, log_cap, retention_ms);
    recent.advance_to(store.next_id());
    recent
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
