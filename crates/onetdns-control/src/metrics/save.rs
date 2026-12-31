use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::stats::Stats;
use super::store::StoreOpts;
use super::totals::Totals;

#[derive(Clone, Default, PartialEq, Eq)]
pub struct PersistOpts {
    pub stats_file: Option<PathBuf>,

    pub flush_secs: u64,

    pub querylog_store: Option<StoreOpts>,
}

struct LastFailure {
    path: u64,
    message: u64,
    at: Instant,
}

pub(super) struct PersistWarnings {
    /// Per-process seed, so input cannot choose fingerprint collisions.
    fingerprint_state: RandomState,
    last: Option<LastFailure>,
}

impl Default for PersistWarnings {
    fn default() -> Self {
        Self {
            fingerprint_state: RandomState::new(),
            last: None,
        }
    }
}

impl PersistWarnings {
    fn should_log(&mut self, path: &Path, message: &str, now: Instant) -> bool {
        let path = self.fingerprint_state.hash_one(("path", path));
        let message = self.fingerprint_state.hash_one(("message", message));
        let should_log = self.last.as_ref().is_none_or(|last| {
            last.path != path
                || last.message != message
                || now.saturating_duration_since(last.at) >= Duration::from_secs(60)
        });
        if should_log {
            self.last = Some(LastFailure {
                path,
                message,
                at: now,
            });
        }
        should_log
    }
}

pub(super) fn flush_stats(
    stats: &Stats,
    path: &Path,
    counted: Totals,
    warnings: &mut PersistWarnings,
) -> std::io::Result<()> {
    let saved = stats.save_file(path, counted);
    match &saved {
        Ok(()) => warnings.last = None,
        Err(error) => {
            stats
                .metrics
                .persist_failures
                .fetch_add(1, Ordering::Relaxed);
            if warnings.should_log(path, &error.to_string(), Instant::now()) {
                onetdns_core::warn!(event = "stats.persist_flush_failed", path = %path.display(), %error, "Could not save the statistics file");
            }
        }
    }
    saved
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/save.rs"]
mod tests;
