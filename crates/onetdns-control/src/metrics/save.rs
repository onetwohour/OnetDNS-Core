//! Saving the stats and query log files, logging the same failure at most once a minute.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use onetdns_core::MutexExt;

use super::event::events;
use super::store::StoreOpts;
use super::top::TopCounters;
use super::totals::Metrics;
use crate::querylog::recent::RecentLog;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct PersistOpts {
    pub querylog_file: Option<PathBuf>,

    pub stats_file: Option<PathBuf>,

    pub flush_secs: u64,

    /// On-disk query log.
    pub querylog_store: Option<StoreOpts>,
}

impl PersistOpts {
    pub(super) fn enabled(&self) -> bool {
        self.querylog_file.is_some() || self.stats_file.is_some()
    }
}

#[derive(Clone, Copy)]
enum PersistKind {
    Querylog,
    Stats,
}

impl PersistKind {
    fn as_str(self) -> &'static str {
        match self {
            PersistKind::Querylog => "querylog",
            PersistKind::Stats => "stats",
        }
    }
}

/// Fingerprint of the last failure of one kind, and when it was reported.
struct PersistWarningState {
    /// Fingerprint, so the path itself is not kept.
    path: u64,
    /// Fingerprint, so the error text is not kept.
    message: u64,
    last: Instant,
}

/// Suppresses repeated warnings, with a fixed slot per kind.
pub(super) struct PersistWarnings {
    /// Per-process seed, so input cannot choose fingerprint collisions.
    fingerprint_state: RandomState,
    querylog: Option<PersistWarningState>,
    stats: Option<PersistWarningState>,
}

impl Default for PersistWarnings {
    fn default() -> Self {
        Self {
            fingerprint_state: RandomState::new(),
            querylog: None,
            stats: None,
        }
    }
}

impl PersistWarnings {
    fn slot_mut(&mut self, kind: PersistKind) -> &mut Option<PersistWarningState> {
        match kind {
            PersistKind::Querylog => &mut self.querylog,
            PersistKind::Stats => &mut self.stats,
        }
    }

    /// Updates the fingerprint state too.
    fn should_log(&mut self, kind: PersistKind, path: &Path, message: &str, now: Instant) -> bool {
        let path = self.fingerprint_state.hash_one(("path", path));
        let message = self.fingerprint_state.hash_one(("message", message));
        let slot = self.slot_mut(kind);
        let should_log = slot
            .as_ref()
            .map(|previous| {
                previous.path != path
                    || previous.message != message
                    || now.saturating_duration_since(previous.last) >= Duration::from_secs(60)
            })
            .unwrap_or(true);
        if should_log {
            *slot = Some(PersistWarningState {
                path,
                message,
                last: now,
            });
        }
        should_log
    }

    fn clear(&mut self, kind: PersistKind) {
        *self.slot_mut(kind) = None;
    }

    #[cfg(test)]
    fn retained_slots(&self) -> usize {
        usize::from(self.querylog.is_some()) + usize::from(self.stats.is_some())
    }
}

fn persist_warning(
    warnings: &mut PersistWarnings,
    kind: PersistKind,
    path: &Path,
    error: Option<&std::io::Error>,
) {
    match error {
        Some(error) => {
            let message = error.to_string();
            let now = Instant::now();
            if warnings.should_log(kind, path, &message, now) {
                onetdns_core::warn!(event = "stats.persist_flush_failed", kind = kind.as_str(), path = %path.display(), error = %error, "Could not save the statistics or query log file");
            }
        }
        None => warnings.clear(kind),
    }
}

pub(super) fn flush_persist(
    persist: &PersistOpts,
    metrics: &Metrics,
    top: &Arc<Mutex<TopCounters>>,
    buf: &Arc<Mutex<RecentLog>>,
    warnings: &mut PersistWarnings,
) {
    if let Some(p) = &persist.querylog_file {
        let b = buf.lock_recover();
        match crate::persist::save_querylog(p, events(&b)) {
            Ok(()) => persist_warning(warnings, PersistKind::Querylog, p, None),
            Err(e) => {
                metrics.persist_failures.fetch_add(1, Ordering::Relaxed);
                persist_warning(warnings, PersistKind::Querylog, p, Some(&e));
            }
        }
    }
    if let Some(p) = &persist.stats_file {
        let t = top.lock_recover();
        match crate::persist::save_stats(p, metrics, &t) {
            Ok(()) => persist_warning(warnings, PersistKind::Stats, p, None),
            Err(e) => {
                metrics.persist_failures.fetch_add(1, Ordering::Relaxed);
                persist_warning(warnings, PersistKind::Stats, p, Some(&e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_warning_state_is_bounded_by_active_kinds() {
        let mut warnings = PersistWarnings::default();
        let now = Instant::now();
        for index in 0..64 {
            let path = PathBuf::from(format!("unwritable-{index}.json"));
            assert!(warnings.should_log(PersistKind::Stats, &path, "denied", now));
        }
        assert_eq!(
            warnings.retained_slots(),
            1,
            "과거 저장 경로가 프로세스 수명 동안 계속 쌓이면 안 됩니다"
        );

        let path = Path::new("unwritable-63.json");
        assert!(!warnings.should_log(PersistKind::Stats, path, "denied", now));
        assert!(warnings.should_log(PersistKind::Stats, path, "read-only", now));
        assert!(!warnings.should_log(
            PersistKind::Stats,
            path,
            "read-only",
            now + Duration::from_secs(59)
        ));
        assert!(warnings.should_log(
            PersistKind::Stats,
            path,
            "read-only",
            now + Duration::from_secs(60)
        ));

        assert!(warnings.should_log(
            PersistKind::Querylog,
            Path::new("queries.jsonl"),
            "denied",
            now
        ));
        assert_eq!(warnings.retained_slots(), 2);
        warnings.clear(PersistKind::Stats);
        assert_eq!(warnings.retained_slots(), 1);
        warnings.clear(PersistKind::Querylog);
        assert_eq!(warnings.retained_slots(), 0);
    }
}
