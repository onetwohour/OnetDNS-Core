//! Threads a generation starts: sleeps that end on their stop signal, and joining them when
//! the generation ends.

use std::sync::Arc;
use std::time::Duration;

/// Holds every thread a generation started, to stop them together.
pub(crate) struct ServiceCleanup {
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    threads: Arc<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>>,
}

impl ServiceCleanup {
    pub(crate) fn new(shutdown: Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self {
            shutdown,
            threads: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn track(&self, thread: std::thread::JoinHandle<()>) {
        track_service_thread(&self.threads, thread);
    }

    pub(crate) fn tracker(&self) -> Arc<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>> {
        self.threads.clone()
    }

    /// Signals shutdown and waits for every thread; otherwise a listener still holding its port
    /// meets the next generation binding the same port.
    pub(crate) fn shutdown_and_join(&self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::SeqCst);
        loop {
            let threads = {
                let mut threads = self
                    .threads
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                std::mem::take(&mut *threads)
            };
            if threads.is_empty() {
                break;
            }
            for thread in threads {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for ServiceCleanup {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

pub(crate) fn track_service_thread(
    threads: &Arc<std::sync::Mutex<Vec<std::thread::JoinHandle<()>>>>,
    thread: std::thread::JoinHandle<()>,
) {
    threads
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(thread);
}

/// Returns early on shutdown.
pub(crate) fn sleep_or_shutdown(secs: u64, shutdown: &std::sync::atomic::AtomicBool) -> bool {
    use std::sync::atomic::Ordering;
    for _ in 0..(secs.saturating_mul(2)) {
        if shutdown.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    shutdown.load(Ordering::Relaxed)
}

/// Also watches this job's own stop signal, since removing a source from the config stops only
/// its watcher. True when either is set; the loop should end.
pub(crate) fn sleep_or_retire(
    secs: u64,
    shutdown: &std::sync::atomic::AtomicBool,
    retire: &std::sync::atomic::AtomicBool,
) -> bool {
    use std::sync::atomic::Ordering;
    for _ in 0..(secs.saturating_mul(2)) {
        if shutdown.load(Ordering::Relaxed) || retire.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    shutdown.load(Ordering::Relaxed) || retire.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_cleanup_signals_and_joins_tracked_threads() {
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cleanup = ServiceCleanup::new(shutdown.clone());
        let tracker = cleanup.tracker();
        let worker_shutdown = shutdown.clone();
        let worker_finished = finished.clone();
        let worker_late_finished = late_finished.clone();
        cleanup.track(std::thread::spawn(move || {
            while !worker_shutdown.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(50));
            worker_finished.store(true, std::sync::atomic::Ordering::SeqCst);
            track_service_thread(
                &tracker,
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(20));
                    worker_late_finished.store(true, std::sync::atomic::Ordering::SeqCst);
                }),
            );
        }));

        let started = std::time::Instant::now();
        drop(cleanup);
        assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
        assert!(late_finished.load(std::sync::atomic::Ordering::SeqCst));
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
