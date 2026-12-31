use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use super::store::failure_ttl;

const USED: u32 = 1 << 31;
const STALE_OK: u32 = 1 << 30;
const ONE_FAILURE: u32 = 1 << 26;
const MOST_FAILURES: u32 = 0xf;
const FAILURES: u32 = MOST_FAILURES * ONE_FAILURE;
const DUE_AGE_SECS: u32 = ONE_FAILURE - 1;

pub(super) struct Marks(AtomicU32);

impl Default for Marks {
    fn default() -> Self {
        Self::new(DUE_AGE_SECS, false)
    }
}

impl Marks {
    pub(super) fn new(due: u32, stale_ok: bool) -> Self {
        let stale_ok = if stale_ok { STALE_OK } else { 0 };
        Self(AtomicU32::new(due.min(DUE_AGE_SECS) | stale_ok))
    }

    pub(super) fn at_age(&self, age: u32, lifetime: u32) -> Self {
        let marks = self.0.load(Ordering::Relaxed);
        let mut due = (marks & DUE_AGE_SECS).saturating_sub(age);
        if marks & FAILURES == 0 {
            due = due.min(lifetime);
        }
        Self(AtomicU32::new(marks & (STALE_OK | FAILURES) | due))
    }

    pub(super) fn due(&self) -> u32 {
        self.0.load(Ordering::Relaxed) & DUE_AGE_SECS
    }

    pub(super) fn stale_ok(&self) -> bool {
        self.0.load(Ordering::Relaxed) & STALE_OK != 0
    }

    /// Written only while unset, so hits leave the entry's cache line shared.
    pub(super) fn mark_used(&self) {
        if self.0.load(Ordering::Relaxed) & USED == 0 {
            self.0.fetch_or(USED, Ordering::Relaxed);
        }
    }

    pub(super) fn take_used(&self) -> bool {
        let used = self.0.load(Ordering::Relaxed) & USED != 0;
        if used {
            self.0.fetch_and(!USED, Ordering::Relaxed);
        }
        used
    }

    pub(super) fn claim(&self, age: u32) -> bool {
        let marks = self.0.load(Ordering::Relaxed);
        let claimed = marks & !DUE_AGE_SECS | age.saturating_add(1).min(DUE_AGE_SECS);
        age >= marks & DUE_AGE_SECS
            && self
                .0
                .compare_exchange(marks, claimed, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }

    pub(super) fn put_off(&self, age: u32) {
        self.update(|marks| marks & !DUE_AGE_SECS | age.saturating_add(1).min(DUE_AGE_SECS));
    }

    pub(super) fn back_off(&self, age: u32) {
        self.update(|marks| {
            let failed = (marks & FAILURES) / ONE_FAILURE;
            let last = failed.checked_sub(1).map(|doubled| 1 << doubled);
            let wait = failure_ttl(last.map(Duration::from_secs)).as_secs() as u32;
            let failures = (failed + 1).min(MOST_FAILURES) * ONE_FAILURE;
            marks & (USED | STALE_OK) | failures | age.saturating_add(wait).min(DUE_AGE_SECS)
        });
    }

    fn update(&self, change: impl Fn(u32) -> u32) {
        let change = |marks| Some(change(marks));
        let _ = self
            .0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, change);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/marks.rs"]
mod tests;
