use std::sync::{Condvar, Mutex, PoisonError};

use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;

/// Raft's apply thread waits for it while a holder may be waiting for that thread.
pub(crate) struct ConfigWriteLock {
    held: Mutex<bool>,
    released: Condvar,
}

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

    /// Whoever raises `stop` calls [`Self::wake`].
    pub(crate) fn lock_unless(&self, stop: &Signal) -> Option<ConfigWriteGuard<'_>> {
        let mut held = self.held.lock_recover();
        while *held {
            if stop.is_raised() {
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
