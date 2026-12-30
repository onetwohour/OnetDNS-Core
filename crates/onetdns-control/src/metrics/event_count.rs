//! A count of events that threads wait on.

use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Instant;

use onetdns_core::MutexExt;

#[derive(Default)]
pub(crate) struct EventCount {
    count: Mutex<u64>,
    advanced: Condvar,
}

impl EventCount {
    pub(crate) fn advance(&self) {
        let mut count = self.count.lock_recover();
        *count = count.wrapping_add(1);
        drop(count);
        self.advanced.notify_all();
    }

    /// Waits for the count to leave `seen`, which then follows it, or until `by`.
    pub(crate) fn wait(&self, seen: &mut u64, by: Instant) {
        let mut count = self.count.lock_recover();
        while *count == *seen {
            let left = by.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            count = self
                .advanced
                .wait_timeout(count, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        *seen = *count;
    }
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/event_count.rs"]
mod tests;
