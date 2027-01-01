use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::Path;
use std::time::{Duration, Instant};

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
    pub(super) fn forget(&mut self) {
        self.last = None;
    }

    pub(super) fn should_log(&mut self, path: &Path, message: &str, now: Instant) -> bool {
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

#[cfg(test)]
#[path = "../../tests/unit/recording/warnings.rs"]
mod tests;
