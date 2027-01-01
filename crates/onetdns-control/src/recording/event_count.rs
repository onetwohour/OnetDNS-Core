use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Instant;

use onetdns_core::MutexExt;

#[derive(Default)]
pub(crate) struct EventCount {
    count: Mutex<u64>,
    advanced: Condvar,
    listeners: AtomicUsize,
}

pub(crate) struct Listening(Arc<EventCount>);

impl Drop for Listening {
    fn drop(&mut self) {
        self.0.listeners.fetch_sub(1, Ordering::Relaxed);
    }
}

impl EventCount {
    pub(crate) fn listen(self: &Arc<Self>) -> Listening {
        self.listeners.fetch_add(1, Ordering::Relaxed);
        Listening(self.clone())
    }

    /// A shard's lock orders this after the `listen` that came before the shard was emptied.
    pub(crate) fn tell_listeners(&self) {
        if self.listeners.load(Ordering::Relaxed) > 0 {
            self.advance();
        }
    }

    pub(crate) fn advance(&self) {
        let mut count = self.count.lock_recover();
        *count = count.wrapping_add(1);
        drop(count);
        self.advanced.notify_all();
    }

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
#[path = "../../tests/unit/recording/event_count.rs"]
mod tests;
