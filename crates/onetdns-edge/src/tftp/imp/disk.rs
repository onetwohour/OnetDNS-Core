use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use onetdns_core::places::Room;
use onetdns_core::poll::Waker;
use onetdns_core::quota::EXCHANGES;
use onetdns_core::upstream;

type Job = Box<dyn FnOnce() + Send>;

pub(super) struct Disk {
    jobs: Option<Sender<Job>>,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    transfers: AtomicUsize,
    room: Room,
    pub(super) left: fn() -> usize,
}

impl Disk {
    pub(super) fn start(name: &str, waker: Arc<Waker>) -> io::Result<Self> {
        let (jobs, queue) = mpsc::channel::<Job>();
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        let thread = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                for job in queue {
                    // A job dropped unrun drops what it holds, such as an upload's temporary file.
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
            room: Room::of(&EXCHANGES),
            left: upstream::left,
        })
    }

    pub(super) fn has_room(&self) -> bool {
        let transfers = self.transfers.load(Ordering::Relaxed) + 1;
        transfers <= (self.left)() && self.room.fits(transfers)
    }

    pub(super) fn enter(&self) {
        self.transfers.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn leave(&self) {
        let transfers = self.transfers.fetch_sub(1, Ordering::Relaxed) - 1;
        self.room.shrink(transfers);
    }

    pub(super) fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Receiver<T> {
        let (done, outcome) = mpsc::sync_channel(1);
        if let Some(jobs) = &self.jobs {
            // Fails only once the thread is gone.
            let _ = jobs.send(Box::new(move || {
                let _ = done.send(work());
            }));
        }
        outcome
    }
}

impl Drop for Disk {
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
