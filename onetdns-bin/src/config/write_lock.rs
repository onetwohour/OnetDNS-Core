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
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// Whether `waiter` ends within a time no working wait comes near.
    fn ends<T>(waiter: &std::thread::JoinHandle<T>) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !waiter.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        waiter.is_finished()
    }

    fn waiter(
        lock: &Arc<ConfigWriteLock>,
        stop: &Arc<AtomicBool>,
    ) -> std::thread::JoinHandle<bool> {
        let (lock, stop) = (lock.clone(), stop.clone());
        std::thread::spawn(move || lock.lock_unless(&stop).is_some())
    }

    #[test]
    /// A thread that stops Raft while holding the lock waits for the apply thread, which waits for
    /// the lock.
    fn a_waiter_told_to_stop_gives_the_wait_up() {
        let lock = Arc::new(ConfigWriteLock::new());
        let stop = Arc::new(AtomicBool::new(false));
        let held = lock.lock();
        let waiter = waiter(&lock, &stop);
        std::thread::sleep(Duration::from_millis(20));
        stop.store(true, Ordering::Release);
        lock.wake();
        let gave_up = ends(&waiter);
        drop(held);

        assert!(gave_up, "멈추라고 한 뒤에도 잠금을 기다렸습니다");
        assert!(!waiter.join().unwrap(), "쥐고 있던 잠금을 함께 잡았습니다");
        assert!(
            lock.lock_unless(&stop).is_some(),
            "비어 있는 잠금은 멈추라고 한 뒤에도 잡아야 합니다"
        );
    }

    #[test]
    fn a_waiter_not_told_to_stop_waits_for_the_lock() {
        let lock = Arc::new(ConfigWriteLock::new());
        let stop = Arc::new(AtomicBool::new(false));
        let held = lock.lock();
        let waiter = waiter(&lock, &stop);
        std::thread::sleep(Duration::from_millis(20));
        lock.wake();
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            !waiter.is_finished(),
            "멈추라는 말 없이 기다림을 포기했습니다"
        );

        drop(held);
        assert!(
            ends(&waiter),
            "풀린 잠금을 기다리던 쪽이 깨어나지 않았습니다"
        );
        assert!(waiter.join().unwrap());
    }
}
