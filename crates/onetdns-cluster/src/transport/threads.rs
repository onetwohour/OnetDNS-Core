//! The threads a running node owns and what they wait on.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub(super) type RuntimeThreads = Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>;

pub(super) fn track_thread(threads: &RuntimeThreads, thread: std::thread::JoinHandle<()>) {
    let mut guard = lock(threads);

    guard.retain(|handle| !handle.is_finished());
    guard.push(thread);
}

/// Must finish on reload: a thread left behind keeps the next generation from opening the same
/// port.
pub(super) fn join_threads(threads: &RuntimeThreads) {
    loop {
        let batch = {
            let mut threads = lock(threads);
            std::mem::take(&mut *threads)
        };
        if batch.is_empty() {
            break;
        }
        for thread in batch {
            let _ = thread.join();
        }
    }
}

/// Cleans up threads already started when startup fails. Call `disarm` on success, or cleanup runs
/// after a good start too.
pub(super) struct RuntimeStartupGuard {
    pub(super) shutdown: Arc<AtomicBool>,
    pub(super) threads: RuntimeThreads,
    pub(super) armed: bool,
}

impl RuntimeStartupGuard {
    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RuntimeStartupGuard {
    fn drop(&mut self) {
        if self.armed {
            self.shutdown.store(true, Ordering::Relaxed);
            join_threads(&self.threads);
        }
    }
}

/// Recovers poisoned locks so one thread's panic does not stall the cluster.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// Sleeps in short steps so shutdown is noticed promptly. Returns true when shutdown was requested.
pub(super) fn wait_for_shutdown(duration: Duration, shutdown: &AtomicBool) -> bool {
    let deadline = Instant::now().checked_add(duration);
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return true;
        }
        let Some(remaining) = deadline.and_then(|end| end.checked_duration_since(Instant::now()))
        else {
            return false;
        };
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

pub(super) fn signal_progress(progress: &Arc<(Mutex<u64>, Condvar)>) {
    let (generation, condition) = &**progress;
    let mut value = lock(generation);
    *value = value.wrapping_add(1);
    condition.notify_all();
}
