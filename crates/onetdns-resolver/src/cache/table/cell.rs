use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicPtr, Ordering};

use onetdns_core::Uptime;

use super::super::entry::{EntryRef, Head};

/// The low bits, zero in the address of an entry, say when to look at it again.
pub(super) struct Cell(AtomicPtr<Head>);

#[derive(Clone, Copy)]
pub(super) struct Tick(u64);

const TICKS: usize = 8;

const HALF_TURN: u64 = TICKS as u64 / 2;

const _: () = assert!(align_of::<Head>() >= TICKS);

impl Tick {
    pub(super) const START: Self = Self(0);

    /// An entry is read once in four ticks until it ends, and stays up to two past its end.
    pub(super) const SECS: u64 = 64;

    pub(super) fn of(now: Uptime) -> Self {
        Self(now.since_boot().as_secs() / Self::SECS)
    }

    pub(super) fn after(self, secs: u64) -> Self {
        Self(self.0 + 1 + (secs / Self::SECS).min(HALF_TURN - 1))
    }

    fn has_come(self, now: Tick) -> bool {
        now.0.wrapping_sub(self.0) & HALF_TURN == 0
    }
}

impl Cell {
    pub(super) fn empty() -> Self {
        Self(AtomicPtr::new(ptr::null_mut()))
    }

    pub(super) fn entry(&self, order: Ordering) -> Option<EntryRef> {
        let held = self.0.load(order);
        EntryRef::from_ptr(held.map_addr(|addr| addr & !(TICKS - 1)))
    }

    pub(super) fn check(&self) -> Tick {
        Tick((self.0.load(Ordering::Relaxed).addr() % TICKS) as u64)
    }

    /// Each was `set`, or found not due, at `since` or later, or the tick held may be a past one.
    pub(super) fn any_due(cells: &[Self], since: Tick, now: Tick) -> bool {
        let unknown = now.0.saturating_sub(since.0) > HALF_TURN;
        // No branch on a cell, because which ones are empty cannot be predicted.
        cells.iter().fold(unknown, |due, cell| {
            let held = cell.0.load(Ordering::Relaxed).addr();
            due | (held >= TICKS) & Tick(held as u64).has_come(now)
        })
    }

    pub(super) fn due(&self, since: Tick, now: Tick) -> Option<EntryRef> {
        let due = Self::any_due(slice::from_ref(self), since, now);
        due.then(|| self.entry(Ordering::Relaxed)).flatten()
    }

    pub(super) fn set(&self, entry: EntryRef, check: Tick) {
        let low = check.0 as usize % TICKS;
        let held = entry.as_ptr().map_addr(|addr| addr | low);
        self.0.store(held, Ordering::Release);
    }

    pub(super) fn clear(&self) {
        self.0.store(ptr::null_mut(), Ordering::Release);
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/cache/table/cell.rs"]
mod tests;
