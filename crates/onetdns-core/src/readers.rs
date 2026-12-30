//! Reads that take no shared lock, for structures whose writers unlink what they replace: a writer
//! frees what it unlinked once `Readers::wait` returns.

use std::sync::{Mutex, MutexGuard};

use crate::snapshot::{slot_count, thread_slot};
use crate::MutexExt;

/// A read holds its thread's slot, so it writes only that slot's cache line. Threads past the slot
/// count share slots, which only makes them wait for each other.
pub struct Readers {
    slots: Box<[Slot]>,
}

/// Padded so two threads' slots never share a cache line.
#[repr(align(128))]
struct Slot(Mutex<()>);

/// A read in progress. Taking a second one on the same thread, or calling `wait` while holding one,
/// deadlocks.
pub struct Reading<'a> {
    _slot: MutexGuard<'a, ()>,
}

impl Readers {
    pub fn new() -> Self {
        Self {
            slots: (0..slot_count()).map(|_| Slot(Mutex::new(()))).collect(),
        }
    }

    pub fn enter(&self) -> Reading<'_> {
        Reading {
            _slot: self.slots[thread_slot(self.slots.len())].0.lock_recover(),
        }
    }

    /// Returns once every read in progress when it was called has ended. A read that enters after
    /// `wait` passed its slot sees what the caller did before calling: the slot's lock orders them.
    pub fn wait(&self) {
        for slot in &*self.slots {
            drop(slot.0.lock_recover());
        }
    }

    /// The slots one `wait` visits.
    pub fn slots(&self) -> usize {
        self.slots.len()
    }
}

impl Default for Readers {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "../tests/unit/readers.rs"]
mod tests;
