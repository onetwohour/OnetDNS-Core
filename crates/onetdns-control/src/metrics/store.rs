//! Opening the on-disk query log, and filling the recent log from it.

use std::path::PathBuf;

use super::retention_cutoff_us;
use crate::querylog::recent::RecentLog;
use crate::querylog::record::RecordView;
use crate::querylog::store::{search, Catalog, Hits, Limits, Store};
use crate::querylog::LogQuery;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreOpts {
    pub dir: PathBuf,
    pub max_bytes: u64,
    /// Records older than this are deleted; 0 keeps them whatever their age.
    pub retention_secs: u64,
    /// If the directory cannot be opened, warn and run without it.
    pub optional: bool,
}

impl StoreOpts {
    pub(super) fn limits(&self) -> Limits {
        Limits {
            max_bytes: self.max_bytes,
            retention_us: self.retention_secs.saturating_mul(1_000_000),
        }
    }
}

pub(super) fn open_store(opts: &StoreOpts) -> std::io::Result<Store> {
    let (store, problems) = Store::open(&opts.dir, opts.limits())?;
    for problem in problems {
        onetdns_core::warn!(event = "querylog.segment_unreadable", %problem, "Skipping an unreadable query log segment");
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
pub(super) fn initial_log(store: &Store, log_cap: usize, retention_ms: u64) -> RecentLog {
    let mut recent = newest(&store.catalog().load(), log_cap, retention_ms);
    recent.advance_to(store.next_id());
    recent
}

/// The store's newest `log_cap` records, oldest first.
fn newest(catalog: &Catalog, log_cap: usize, retention_ms: u64) -> RecentLog {
    let mut hits = Hits::default();
    search(catalog, &LogQuery::default(), log_cap, u64::MAX, &mut hits);
    let mut newest: Vec<(u64, RecordView<'_>)> = hits.iter().collect();
    newest.reverse();
    let mut recent = RecentLog::default();
    for (id, record) in newest {
        recent.push(id, record.bytes(), 1);
    }
    recent.trim(log_cap, retention_cutoff_us(retention_ms));
    recent
}

/// The newest `log_cap` records a predecessor left in the store, numbered on after its last, for its
/// successor. None when the store cannot be opened; opening it again to write reports why.
pub(super) fn saved_log(opts: &StoreOpts, log_cap: usize, retention_ms: u64) -> Option<RecentLog> {
    let store = open_store(opts).ok()?;
    Some(initial_log(&store, log_cap, retention_ms))
}

/// Whether the IDs in `recent` go on from those of the store `catalog` lists, whose next is
/// `base`: its newest record below `base` is the one `recent` has under that ID. Records held for
/// a store are numbered after every record it has.
pub(super) fn continues(recent: &RecentLog, catalog: &Catalog, base: u64) -> bool {
    if recent.held_from().is_some_and(|from| from < base) {
        return false;
    }
    let Some((id, ours)) = recent.newest_below(base) else {
        return true;
    };
    let probe = LogQuery {
        before: Some(id.saturating_add(1)),
        ..LogQuery::default()
    };
    let mut hits = Hits::default();
    search(catalog, &probe, 1, u64::MAX, &mut hits);
    let found = hits.iter().next();
    found.is_some_and(|(stored, record)| stored == id && record.bytes() == ours.bytes())
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/store.rs"]
mod tests;
