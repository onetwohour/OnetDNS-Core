use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};

use onetdns_core::MutexExt;

/// Serializes config file edits. A waiter can give its wait up: the Raft apply thread waits for
/// this lock, and a thread holding it may be stopping Raft and so waiting for that thread.
pub(crate) struct ConfigWriteLock {
    held: Mutex<bool>,
    released: Condvar,
}

/// Holds the config write lock until dropped.
pub(crate) struct ConfigWriteGuard<'a>(&'a ConfigWriteLock);

pub(crate) fn config_write_lock() -> &'static ConfigWriteLock {
    static LOCK: ConfigWriteLock = ConfigWriteLock::new();
    &LOCK
}

impl ConfigWriteLock {
    const fn new() -> Self {
        Self {
            held: Mutex::new(false),
            released: Condvar::new(),
        }
    }

    pub(crate) fn lock(&self) -> ConfigWriteGuard<'_> {
        let mut held = self.held.lock_recover();
        while *held {
            held = self
                .released
                .wait(held)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *held = true;
        ConfigWriteGuard(self)
    }

    /// Like [`Self::lock`], but gives the wait up once `stop` is set; whoever sets it calls
    /// [`Self::wake`]. A free lock is taken even then.
    pub(crate) fn lock_unless(&self, stop: &AtomicBool) -> Option<ConfigWriteGuard<'_>> {
        let mut held = self.held.lock_recover();
        while *held {
            if stop.load(Ordering::Acquire) {
                return None;
            }
            held = self
                .released
                .wait(held)
                .unwrap_or_else(PoisonError::into_inner);
        }
        *held = true;
        Some(ConfigWriteGuard(self))
    }

    /// Makes every waiter look at its `stop` again.
    pub(crate) fn wake(&self) {
        let _held = self.held.lock_recover();
        self.released.notify_all();
    }
}

impl Drop for ConfigWriteGuard<'_> {
    fn drop(&mut self) {
        *self.0.held.lock_recover() = false;
        self.0.released.notify_all();
    }
}

#[cfg(test)]
#[path = "../../tests/unit/config/write_lock.rs"]
mod tests;
