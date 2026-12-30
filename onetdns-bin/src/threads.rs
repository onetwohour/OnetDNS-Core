//! Threads a generation starts: groups of jobs stopped together, and joining them when the
//! generation ends.

use std::collections::HashMap;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;

/// A thread started ahead of its job, so that starting the job cannot fail. Dropped without a job,
/// it ends.
pub(crate) struct ReadyThread {
    start: SyncSender<Box<dyn FnOnce() + Send>>,
    thread: JoinHandle<()>,
}

impl ReadyThread {
    pub(crate) fn spawn(name: &str) -> std::io::Result<Self> {
        let (start, jobs) = sync_channel::<Box<dyn FnOnce() + Send>>(1);
        let thread = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                if let Ok(job) = jobs.recv() {
                    job();
                }
            })?;
        Ok(Self { start, thread })
    }

    pub(crate) fn start(self, job: impl FnOnce() + Send + 'static) -> JoinHandle<()> {
        // The thread is waiting for this alone, so it is there to take it.
        let _ = self.start.send(Box::new(job));
        self.thread
    }
}

/// Holds every thread a generation started, to stop them together.
pub(crate) struct ServiceCleanup {
    shutdown: Arc<Signal>,
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl ServiceCleanup {
    pub(crate) fn new(shutdown: Arc<Signal>) -> Self {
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
        self.shutdown.raise();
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

/// Background jobs stopped together. A job's stop signal is registered under a key, and its thread
/// is kept under a name and joined when the job retires, so a job never overlaps the one replacing
/// it.
#[derive(Default)]
pub(crate) struct JobGroup {
    signals: Mutex<Vec<(String, Arc<Signal>)>>,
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

    /// Stops every job and waits for every thread kept. Nothing stays registered, so starting the
    /// group again starts every job.
    pub(crate) fn retire_all(&self) {
        self.lock().stop_where(|_| true);
        self.threads.join_all();
    }

    /// Stops every job without waiting and registers `stop` as the one signal of the jobs that
    /// replace them; `None` only stops.
    pub(crate) fn replace_all(&self, stop: Option<Arc<Signal>>) {
        let mut jobs = self.lock();
        jobs.stop_where(|_| true);
        if let Some(stop) = stop {
            jobs.register("replacement".to_string(), stop);
        }
    }

    /// Retires every job, then registers and returns the stop signal for the jobs started next.
    pub(crate) fn restart(&self) -> Arc<Signal> {
        self.retire_all();
        let stop = Arc::<Signal>::default();
        self.replace_all(Some(stop.clone()));
        stop
    }
}

/// A [`JobGroup`] with its stop signals locked.
pub(crate) struct JobGroupLock<'a> {
    signals: MutexGuard<'a, Vec<(String, Arc<Signal>)>>,
    threads: &'a KeptThreads,
}

impl JobGroupLock<'_> {
    pub(crate) fn contains(&self, key: &str) -> bool {
        self.signals.iter().any(|(have, _)| have == key)
    }

    pub(crate) fn register(&mut self, key: String, stop: Arc<Signal>) {
        self.signals.push((key, stop));
    }

    /// Stops the jobs whose key `pick` selects, without waiting, and returns their keys.
    pub(crate) fn stop_where(&mut self, pick: impl Fn(&str) -> bool) -> Vec<String> {
        let mut stopped = Vec::new();
        self.signals.retain(|(key, stop)| {
            let picked = pick(key);
            if picked {
                stop.raise();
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
#[path = "../tests/unit/threads.rs"]
mod tests;
