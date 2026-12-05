//! Opening the on-disk query log at start; an empty one first imports the saved log file.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_core::{unix_now_us, SnapshotCell};

use super::event::{recent_from_events, QueryEvent};
use super::retention_cutoff_us;
use crate::querylog::recent::RecentLog;
use crate::querylog::record::RecordView;
use crate::querylog::store::{Catalog, Limits, Store};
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

/// Fills the ring from the store. An empty store first imports the saved JSONL log.
pub(super) fn initial_log(
    store: Option<Store>,
    catalog: &SnapshotCell<Catalog>,
    saved: &VecDeque<QueryEvent>,
    log_cap: usize,
    retention_ms: u64,
) -> (RecentLog, Option<Store>) {
    let mut recent = RecentLog::default();
    let Some(mut store) = store else {
        return (recent_from_events(saved), None);
    };
    if store.next_id() == 0 {
        recent = recent_from_events(saved);
        if let Err(error) = store.update_mask_marker(None) {
            onetdns_core::warn!(event = "querylog.import_failed", %error, "Could not import the saved query log file into the query log directory");
            recent.advance_to(store.next_id());
            return (recent, Some(store));
        }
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
                if let Err(error) = store.append(run_first, &run, run_count, unix_now_us()) {
                    onetdns_core::warn!(event = "querylog.import_failed", %error, "Could not import the saved query log file into the query log directory");
                    break;
                }
                run.clear();
                run_count = 0;
            }
        }
    } else {
        let mut hits = crate::querylog::store::Hits::default();
        crate::querylog::store::search(
            &catalog.load(),
            &LogQuery::default(),
            log_cap,
            u64::MAX,
            &mut hits,
        );
        let mut newest: Vec<(u64, RecordView<'_>)> = hits.iter().collect();
        newest.reverse();
        for (id, record) in newest {
            recent.push(id, record.bytes(), 1);
        }
        recent.trim(log_cap, retention_cutoff_us(retention_ms));
    }
    recent.advance_to(store.next_id());
    (recent, Some(store))
}

#[cfg(test)]
mod tests;
