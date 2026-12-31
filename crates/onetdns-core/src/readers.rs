//! A writer frees what it unlinked once `Readers::wait` returns.

use std::sync::{Mutex, MutexGuard};

use crate::snapshot::{slot_count, thread_slot};
use crate::MutexExt;

pub struct Readers {
    slots: Box<[Slot]>,
}

/// Padded so two threads' slots never share a cache line.
#[repr(align(128))]
struct Slot(Mutex<()>);

/// A second one on the same thread deadlocks, as does `wait`.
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

    /// A slot's lock orders a later read behind what the caller did before.
    pub fn wait(&self) {
        for slot in &*self.slots {
            drop(slot.0.lock_recover());
        }
    }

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
