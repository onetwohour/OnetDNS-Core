use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use onetdns_core::MutexExt;

/// The loops that share a socket. Each datagram wakes every one that watches, so the rest park.
pub(super) struct Crew {
    size: usize,
    parked: Mutex<Vec<usize>>,
    /// How many are parked, for a look without the lock.
    count: AtomicUsize,
}

impl Crew {
    pub(super) fn new(size: usize) -> Self {
        Self {
            size,
            parked: Mutex::default(),
            count: AtomicUsize::new(0),
        }
    }

    /// False for the last, or no loop would watch.
    pub(super) fn park(&self, at: usize) -> bool {
        if self.count.load(Ordering::Relaxed) + 1 == self.size {
            return false;
        }
        let mut parked = self.parked.lock_recover();
        if parked.len() + 1 == self.size {
            return false;
        }
        parked.push(at);
        self.count.store(parked.len(), Ordering::Relaxed);
        true
    }

    pub(super) fn call(&self) -> Option<usize> {
        if self.count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let mut parked = self.parked.lock_recover();
        let called = parked.pop();
        self.count.store(parked.len(), Ordering::Relaxed);
        called
    }
}

#[cfg(test)]
#[path = "../../tests/unit/stream/crew.rs"]
mod tests;
