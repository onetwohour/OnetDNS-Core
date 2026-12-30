use std::collections::BTreeSet;
use std::time::Instant;

/// Holds at most one wake-up per slot, so the queue is no longer than the table.
#[derive(Default)]
pub struct Timers {
    queue: BTreeSet<(Instant, usize)>,
    armed: Vec<Option<Instant>>,
}

impl Timers {
    /// An earlier wake-up stays, even one left by the slot's last occupant: `due` returns the slot
    /// then, and the caller arms it again for what it still waits for.
    pub fn arm(&mut self, slot: usize, at: Instant) {
        if slot >= self.armed.len() {
            self.armed.resize(slot + 1, None);
        }
        if let Some(armed) = self.armed[slot] {
            if armed <= at {
                return;
            }
            self.queue.remove(&(armed, slot));
        }
        self.queue.insert((at, slot));
        self.armed[slot] = Some(at);
    }

    pub fn due(&mut self, now: Instant) -> Option<usize> {
        let &(at, slot) = self.queue.first()?;
        if at > now {
            return None;
        }
        self.queue.pop_first();
        self.armed[slot] = None;
        Some(slot)
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.queue.first().map(|&(at, _)| at)
    }
}

#[cfg(test)]
#[path = "../tests/unit/timers.rs"]
mod tests;
