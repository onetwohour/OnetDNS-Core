use std::path::PathBuf;

use super::retention_cutoff_us;
use super::subscription::CopiedRecords;
use crate::querylog::recent::RecentLog;
use crate::querylog::record::RecordView;
use crate::querylog::store::{search, Catalog, Limits, Store};
use crate::querylog::LogQuery;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreOpts {
    pub dir: PathBuf,
    pub max_bytes: u64,
    /// 0 keeps them whatever their age.
    pub retention_secs: u64,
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

pub(super) fn initial_log(store: &Store, log_cap: usize, retention_ms: u64) -> RecentLog {
    let mut recent = newest(&store.catalog().load(), log_cap, retention_ms);
    recent.advance_to(store.next_id());
    recent
}

fn newest(catalog: &Catalog, log_cap: usize, retention_ms: u64) -> RecentLog {
    let mut copied = CopiedRecords::default();
    search(catalog, &LogQuery::default(), None, |id, record| {
        copied.push(id, record);
        copied.len() < log_cap
    });
    let mut newest: Vec<(u64, RecordView<'_>)> = copied.iter().collect();
    newest.reverse();
    let mut recent = RecentLog::default();
    for (id, record) in newest {
        recent.push(id, record.bytes(), 1);
    }
    recent.trim(log_cap, retention_cutoff_us(retention_ms));
    recent
}

pub(super) fn saved_log(opts: &StoreOpts, log_cap: usize, retention_ms: u64) -> Option<RecentLog> {
    let store = open_store(opts).ok()?;
    Some(initial_log(&store, log_cap, retention_ms))
}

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
    let mut same = false;
    search(catalog, &probe, None, |stored, record| {
        same = stored == id && record.bytes() == ours.bytes();
        false
    });
    same
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/store.rs"]
mod tests;
