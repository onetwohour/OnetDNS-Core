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

    /// Holds the thread on a job until the sender returned is used or dropped, or the thread
    /// stops, so a test that fails while holding it still ends.
    #[cfg(test)]
    pub(super) fn hold(&self) -> Sender<()> {
        let (release, held) = mpsc::channel::<()>();
        let stopping = self.stopping.clone();
        let wait = std::time::Duration::from_millis(1);
        let _ = self.run(move || {
            while !stopping.load(Ordering::Relaxed)
                && held.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout)
            {}
        });
        release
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
mod tests {
    use super::super::{RootHandle, TempUpload};
    use super::*;
    use onetdns_core::poll::Bell;
    use onetdns_core::test_scratch::ScratchDir;
    use std::time::Duration;

    #[test]
    fn each_job_rings_the_bell_once_done() {
        let bell = Bell::new().unwrap();
        let disk = Disk::start("tftp-test", bell.addr()).unwrap();
        let ran = disk.run(|| ());
        let rung = onetdns_core::poll::readable(bell.socket(), Duration::from_secs(5));
        assert!(rung.unwrap(), "일을 마쳤는데 벨이 울리지 않았다");
        assert!(ran.try_recv().is_ok(), "일을 마치기 전에 벨이 울렸다");
    }

    #[test]
    /// Stopping waits for the job under way, then drops the jobs still queued along with what they
    /// hold, such as an upload and its temporary file.
    fn stopping_drops_the_jobs_still_queued() {
        let root = ScratchDir::new();
        let bell = Bell::new().unwrap();
        let disk = Disk::start("tftp-test", bell.addr()).unwrap();
        let _held = disk.hold();
        let handle = Arc::new(RootHandle::open(&root).unwrap());
        let upload = TempUpload::create(handle, "up.bin", false).unwrap();
        let outcome = disk.run(move || upload.commit());
        assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 1);
        drop(disk);
        assert!(outcome.try_recv().is_err(), "멈춘 뒤에 업로드를 옮겼다");
        assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 0);
    }
}
