//! Threads that do the file work of transfers. A disk takes as long as it takes, so the server
//! thread hands that work here and goes on serving.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use onetdns_core::poll::Waker;
use onetdns_core::upstream::{self, Room};

type Job = Box<dyn FnOnce() + Send>;

/// One thread, which does its jobs in order.
pub(super) struct Disk {
    jobs: Option<Sender<Job>>,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// Transfers whose file work this thread does. Each has at most one job here at a time.
    transfers: AtomicUsize,
    room: Room,
    /// How many sockets they may hold.
    pub(super) left: fn() -> usize,
}

impl Disk {
    /// Wakes the server thread after each job, to its outcome.
    pub(super) fn start(name: &str, waker: Arc<Waker>) -> io::Result<Self> {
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
                        waker.wake();
                    }
                }
            })?;
        Ok(Disk {
            jobs: Some(jobs),
            stopping,
            thread: Some(thread),
            transfers: AtomicUsize::new(0),
            room: Room::default(),
            left: upstream::left,
        })
    }

    pub(super) fn has_room(&self) -> bool {
        let transfers = self.transfers.load(Ordering::Relaxed) + 1;
        transfers <= (self.left)() && self.room.fits(transfers)
    }

    /// Counts a transfer until it leaves.
    pub(super) fn enter(&self) {
        self.transfers.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn leave(&self) {
        let transfers = self.transfers.fetch_sub(1, Ordering::Relaxed) - 1;
        self.room.shrink(transfers);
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
