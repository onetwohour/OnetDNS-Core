//! Threads a generation starts: sleeps that end on their stop signal, groups of jobs stopped
//! together, and joining them when the generation ends.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use onetdns_core::MutexExt;

/// Holds every thread a generation started, to stop them together.
pub(crate) struct ServiceCleanup {
    shutdown: Arc<AtomicBool>,
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl ServiceCleanup {
    pub(crate) fn new(shutdown: Arc<AtomicBool>) -> Self {
        Self {
            shutdown,
            threads: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn track(&self, thread: JoinHandle<()>) {
        track_service_thread(&self.threads, thread);
    }

    pub(crate) fn tracker(&self) -> Arc<Mutex<Vec<JoinHandle<()>>>> {
        self.threads.clone()
    }

    /// Signals shutdown and waits for every thread; otherwise a listener still holding its port
    /// meets the next generation binding the same port.
    pub(crate) fn shutdown_and_join(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        loop {
            let threads = std::mem::take(&mut *self.threads.lock_recover());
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
    threads: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    thread: JoinHandle<()>,
) {
    threads.lock_recover().push(thread);
}

/// How long a sleeping job goes without looking at its stop signal, which is how long a shutdown
/// may wait for it.
pub(crate) const SHUTDOWN_POLL: Duration = Duration::from_millis(500);

/// Returns early on shutdown.
pub(crate) fn sleep_or_shutdown(secs: u64, shutdown: &AtomicBool) -> bool {
    for _ in 0..Duration::from_secs(secs).as_millis() / SHUTDOWN_POLL.as_millis() {
        if shutdown.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(SHUTDOWN_POLL);
    }
    shutdown.load(Ordering::Relaxed)
}

/// Also watches this job's own stop signal, since removing a source from the config stops only
/// its watcher. True when either is set; the loop should end.
pub(crate) fn sleep_or_retire(secs: u64, shutdown: &AtomicBool, retire: &AtomicBool) -> bool {
    for _ in 0..Duration::from_secs(secs).as_millis() / SHUTDOWN_POLL.as_millis() {
        if shutdown.load(Ordering::Relaxed) || retire.load(Ordering::Relaxed) {
            return true;
        }
        std::thread::sleep(SHUTDOWN_POLL);
    }
    shutdown.load(Ordering::Relaxed) || retire.load(Ordering::Relaxed)
}

/// Background jobs stopped together. A job's stop signal is registered under a key, and its thread
/// is kept under a name and joined when the job retires, so a job never overlaps the one replacing
/// it. `retire(name)` stops the keys `name|...`.
#[derive(Default)]
pub(crate) struct JobGroup {
    signals: Mutex<Vec<(String, Arc<AtomicBool>)>>,
    threads: KeptThreads,
}

impl JobGroup {
    /// Locks the stop signals, so a change made in several steps does not interleave with another.
    pub(crate) fn lock(&self) -> JobGroupLock<'_> {
        JobGroupLock {
            signals: self.signals.lock_recover(),
            threads: &self.threads,
        }
    }

    /// Keeps `thread` to join when its job retires. A thread already kept as `name` is joined
    /// first, so its job must already be stopped.
    pub(crate) fn keep(&self, name: &str, thread: JoinHandle<()>) {
        self.threads.keep(name, thread);
    }

    /// Stops the jobs registered as `name|...` and waits for the thread kept as `name`. Returns
    /// whether any was registered.
    pub(crate) fn retire(&self, name: &str) -> bool {
        let prefix = format!("{name}|");
        let stopped = self.lock().stop_where(|key| key.starts_with(&prefix));
        self.threads.join(name);
        !stopped.is_empty()
    }

    /// Stops every job and waits for every thread kept. Nothing stays registered, so starting the
    /// group again starts every job.
    pub(crate) fn retire_all(&self) {
        self.lock().stop_where(|_| true);
        self.threads.join_all();
    }

    /// Stops every job without waiting and registers `stop` as the one signal of the jobs that
    /// replace them; `None` only stops.
    pub(crate) fn replace_all(&self, stop: Option<Arc<AtomicBool>>) {
        let mut jobs = self.lock();
        jobs.stop_where(|_| true);
        if let Some(stop) = stop {
            jobs.register("replacement".to_string(), stop);
        }
    }

    /// Retires every job, then registers and returns the stop signal for the jobs started next.
    pub(crate) fn restart(&self) -> Arc<AtomicBool> {
        self.retire_all();
        let stop = Arc::new(AtomicBool::new(false));
        self.replace_all(Some(stop.clone()));
        stop
    }
}

/// A [`JobGroup`] with its stop signals locked.
pub(crate) struct JobGroupLock<'a> {
    signals: MutexGuard<'a, Vec<(String, Arc<AtomicBool>)>>,
    threads: &'a KeptThreads,
}

impl JobGroupLock<'_> {
    pub(crate) fn contains(&self, key: &str) -> bool {
        self.signals.iter().any(|(have, _)| have == key)
    }

    pub(crate) fn register(&mut self, key: String, stop: Arc<AtomicBool>) {
        self.signals.push((key, stop));
    }

    /// Stops the jobs whose key `pick` selects, without waiting, and returns their keys.
    pub(crate) fn stop_where(&mut self, pick: impl Fn(&str) -> bool) -> Vec<String> {
        let mut stopped = Vec::new();
        self.signals.retain(|(key, stop)| {
            let picked = pick(key);
            if picked {
                stop.store(true, Ordering::Release);
                stopped.push(key.clone());
            }
            !picked
        });
        stopped
    }

    /// Waits for the thread kept as `name`; its job must already be stopped.
    pub(crate) fn join(&self, name: &str) {
        self.threads.join(name);
    }

    /// [`JobGroup::keep`] while the lock is held.
    pub(crate) fn keep(&self, name: &str, thread: JoinHandle<()>) {
        self.threads.keep(name, thread);
    }
}

/// Threads by name; each is joined only after its job is stopped.
#[derive(Default)]
struct KeptThreads(Mutex<HashMap<String, JoinHandle<()>>>);

impl KeptThreads {
    fn join(&self, name: &str) {
        let thread = self.0.lock_recover().remove(name);
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }

    fn keep(&self, name: &str, thread: JoinHandle<()>) {
        self.join(name);
        self.0.lock_recover().insert(name.to_string(), thread);
    }

    fn join_all(&self) {
        let threads: Vec<_> = self.0.lock_recover().drain().collect();
        for (_, thread) in threads {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A job that keeps running for a while after its stop signal, then marks itself done.
    fn slow_job(stop: Arc<AtomicBool>, done: Arc<AtomicBool>) -> JoinHandle<()> {
        std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(200));
            done.store(true, Ordering::Release);
        })
    }

    #[test]
    /// Restart hooks retire the group and keep the new thread by name, so a job never overlaps the
    /// one it replaces, and retiring the group returns only once its jobs have ended.
    fn a_group_stops_and_waits_for_the_jobs_it_keeps() {
        let jobs = JobGroup::default();
        let first = Arc::new(AtomicBool::new(false));
        jobs.keep("job", slow_job(jobs.restart(), first.clone()));

        jobs.retire_all();
        assert!(
            first.load(Ordering::Acquire),
            "retiring returned before the job ended"
        );

        let second = Arc::new(AtomicBool::new(false));
        jobs.keep("job", slow_job(jobs.restart(), second.clone()));
        let third = Arc::new(AtomicBool::new(false));
        let next = Arc::new(AtomicBool::new(false));
        jobs.replace_all(Some(next.clone()));
        jobs.keep("job", slow_job(next, third.clone()));
        assert!(
            second.load(Ordering::Acquire),
            "the replaced job was still running"
        );

        jobs.retire_all();
        assert!(
            third.load(Ordering::Acquire),
            "retiring returned before the job ended"
        );
    }

    #[test]
    /// The dashboard listeners `control` and `control-https` share a group; retiring one must
    /// leave the other running.
    fn retiring_a_name_stops_only_its_own_jobs() {
        let jobs = JobGroup::default();
        let mine = Arc::new(AtomicBool::new(false));
        let other = Arc::new(AtomicBool::new(false));
        jobs.lock().register("control|a".to_string(), mine.clone());
        jobs.lock()
            .register("control-https|a".to_string(), other.clone());

        assert!(jobs.retire("control"));
        assert!(mine.load(Ordering::Acquire));
        assert!(!other.load(Ordering::Acquire));
        assert!(!jobs.retire("control"));
    }

    #[test]
    fn service_cleanup_signals_and_joins_tracked_threads() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let late_finished = Arc::new(AtomicBool::new(false));
        let cleanup = ServiceCleanup::new(shutdown.clone());
        let tracker = cleanup.tracker();
        let worker_shutdown = shutdown.clone();
        let worker_finished = finished.clone();
        let worker_late_finished = late_finished.clone();
        cleanup.track(std::thread::spawn(move || {
            while !worker_shutdown.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(50));
            worker_finished.store(true, Ordering::SeqCst);
            track_service_thread(
                &tracker,
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(20));
                    worker_late_finished.store(true, Ordering::SeqCst);
                }),
            );
        }));

        let started = std::time::Instant::now();
        drop(cleanup);
        assert!(finished.load(Ordering::SeqCst));
        assert!(late_finished.load(Ordering::SeqCst));
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}
