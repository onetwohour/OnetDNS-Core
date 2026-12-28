//! Saving the stats file, logging the same failure at most once a minute.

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

    /// On-disk query log.
    pub querylog_store: Option<StoreOpts>,
}

/// Fingerprint of the last failure, and when it was reported.
struct LastFailure {
    /// Fingerprint, so the path itself is not kept.
    path: u64,
    /// Fingerprint, so the error text is not kept.
    message: u64,
    at: Instant,
}

/// Suppresses repeated warnings.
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

/// [`Stats::save_file`], counting and warning when it fails.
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
mod tests {
    use super::*;

    #[test]
    fn a_repeated_failure_is_logged_once_a_minute() {
        let mut warnings = PersistWarnings::default();
        let now = Instant::now();
        let path = Path::new("unwritable.json");
        assert!(warnings.should_log(path, "denied", now));
        assert!(!warnings.should_log(path, "denied", now));
        assert!(warnings.should_log(path, "read-only", now));
        assert!(!warnings.should_log(path, "read-only", now + Duration::from_secs(59)));
        assert!(warnings.should_log(path, "read-only", now + Duration::from_secs(60)));
        assert!(warnings.should_log(Path::new("other.json"), "read-only", now));
    }
}
