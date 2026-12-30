//! Threads that do the file work of transfers. A disk takes as long as it takes, so the server
//! thread hands that work here and goes on serving.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use onetdns_core::poll::ring;

type Job = Box<dyn FnOnce() + Send>;

/// One thread, which does its jobs in order.
pub(super) struct Disk {
    jobs: Option<Sender<Job>>,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// Transfers whose file work this thread does, counted by the transfers themselves. Each has
    /// at most one job here at a time.
    pub(super) transfers: AtomicUsize,
}

impl Disk {
    /// Rings `bell` after each job, so the server thread wakes to its outcome.
    pub(super) fn start(name: &str, bell: SocketAddr) -> io::Result<Self> {
        let (jobs, queue) = mpsc::channel::<Job>();
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        let thread = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                for job in queue {
                    // A job dropped unrun drops what it holds, such as an upload and its temporary
                    // file.
                    if !stop.load(Ordering::Relaxed) {
                        job();
                        ring(bell);
                    }
                }
            })?;
        Ok(Disk {
            jobs: Some(jobs),
            stopping,
            thread: Some(thread),
            transfers: AtomicUsize::new(0),
        })
    }

    /// Runs `work` on the thread. Its outcome arrives on the channel returned, which reports itself
    /// disconnected if the work is dropped unrun.
    pub(super) fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Receiver<T> {
        let (done, outcome) = mpsc::sync_channel(1);
        if let Some(jobs) = &self.jobs {
            // Fails only once the thread is gone, and then drops the job.
            let _ = jobs.send(Box::new(move || {
                let _ = done.send(work());
            }));
        }
        outcome
    }
}

impl Drop for Disk {
    /// Drops the jobs still queued, and waits for the one under way.
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Relaxed);
        self.jobs = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/tftp/imp/disk.rs"]
mod tests;
