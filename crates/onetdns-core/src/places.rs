mod room;

use std::sync::atomic::{AtomicUsize, Ordering};

pub use room::{Pool, Room};

#[derive(Debug, Default)]
pub struct Places(AtomicUsize);

impl Places {
    pub const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    pub fn take(&self, limit: usize) -> Option<Place<'_>> {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                (held < limit).then_some(held + 1)
            })
            .ok()
            .map(|_| Place(self))
    }

    pub fn held(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    pub fn left(&self, limit: usize) -> usize {
        limit.saturating_sub(self.held())
    }
}

#[must_use]
#[derive(Debug)]
pub struct Place<'a>(&'a Places);

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let Places(held) = self.0;
        held.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[path = "../tests/unit/places.rs"]
mod tests;
