use std::collections::HashMap;
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

use onetdns_core::signal::Signal;
use onetdns_core::MutexExt;

/// Started ahead, so that starting the job cannot fail.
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

    /// A listener still holding its port would fail the next generation's bind.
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

#[derive(Default)]
pub(crate) struct JobGroup {
    signals: Mutex<Vec<(String, Arc<Signal>)>>,
    threads: KeptThreads,
}

impl JobGroup {
    pub(crate) fn lock(&self) -> JobGroupLock<'_> {
        JobGroupLock {
            signals: self.signals.lock_recover(),
            threads: &self.threads,
        }
    }

    /// The job already kept as `name` must be stopped.
    pub(crate) fn keep(&self, name: &str, thread: JoinHandle<()>) {
        self.threads.keep(name, thread);
    }

    pub(crate) fn retire_all(&self) {
        self.lock().stop_where(|_| true);
        self.threads.join_all();
    }

    pub(crate) fn replace_all(&self, stop: Option<Arc<Signal>>) {
        let mut jobs = self.lock();
        jobs.stop_where(|_| true);
        if let Some(stop) = stop {
            jobs.register("replacement".to_string(), stop);
        }
    }

    pub(crate) fn restart(&self) -> Arc<Signal> {
        self.retire_all();
        let stop = Arc::<Signal>::default();
        self.replace_all(Some(stop.clone()));
        stop
    }
}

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

    /// Its job must already be stopped.
    pub(crate) fn join(&self, name: &str) {
        self.threads.join(name);
    }

    pub(crate) fn keep(&self, name: &str, thread: JoinHandle<()>) {
        self.threads.keep(name, thread);
    }
}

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
