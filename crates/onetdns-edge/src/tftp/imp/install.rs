//! The thread that puts finished uploads in place. Syncing a file and its directory takes as long
//! as the disk is slow, so the server thread hands that work here and goes on serving.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread::JoinHandle;

use onetdns_core::poll::{ring, Bell};

use super::TempUpload;

type Job = Box<dyn FnOnce() + Send>;

/// One thread: every upload lands in the same directory, so a disk that stalls one install stalls
/// them all, and more threads would only wait alongside. A transfer keeps its slot until its
/// install is done, so the transfer limit also bounds the queue.
pub(super) struct Installer {
    jobs: Option<Sender<Job>>,
    bell: Bell,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Installer {
    pub(super) fn start() -> io::Result<Self> {
        let bell = Bell::new()?;
        let (jobs, queue) = mpsc::channel::<Job>();
        let stopping = Arc::new(AtomicBool::new(false));
        let (stop, done) = (stopping.clone(), bell.addr());
        let thread = std::thread::Builder::new()
            .name("tftp-install".into())
            .spawn(move || {
                for job in queue {
                    // A job dropped unrun drops its upload, and the upload its temporary file.
                    if !stop.load(Ordering::Relaxed) {
                        job();
                        ring(done);
                    }
                }
            })?;
        Ok(Installer {
            jobs: Some(jobs),
            bell,
            stopping,
            thread: Some(thread),
        })
    }

    /// Rings after each job, so the server thread wakes to its outcome.
    pub(super) fn bell(&self) -> &Bell {
        &self.bell
    }

    /// Queues `upload` to be put in place; its outcome arrives on the channel returned.
    pub(super) fn install(&self, upload: TempUpload) -> io::Result<Receiver<io::Result<()>>> {
        let (done, outcome) = mpsc::sync_channel(1);
        self.queue(move || {
            let _ = done.send(upload.commit());
        })?;
        Ok(outcome)
    }

    fn queue(&self, job: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let queued = self
            .jobs
            .as_ref()
            .is_some_and(|jobs| jobs.send(Box::new(job)).is_ok());
        if queued {
            Ok(())
        } else {
            Err(io::Error::other("the TFTP install thread has stopped"))
        }
    }

    /// Holds the thread on a job until the sender returned is used or dropped, or the installer
    /// stops, so a test that fails while holding it still ends.
    #[cfg(test)]
    pub(super) fn hold(&self) -> Sender<()> {
        let (release, held) = mpsc::channel::<()>();
        let stopping = self.stopping.clone();
        let wait = std::time::Duration::from_millis(1);
        self.queue(move || {
            while !stopping.load(Ordering::Relaxed)
                && held.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout)
            {}
        })
        .unwrap();
        release
    }
}

impl Drop for Installer {
    /// Drops the installs still queued, and waits for the one under way.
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
    use super::super::RootHandle;
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;
    use std::time::Duration;

    #[test]
    fn each_job_rings_the_bell_once_done() {
        let installer = Installer::start().unwrap();
        let (done, ran) = mpsc::channel();
        installer.queue(move || done.send(()).unwrap()).unwrap();
        let rung = onetdns_core::poll::readable(installer.bell().socket(), Duration::from_secs(5));
        assert!(rung.unwrap(), "일을 마쳤는데 벨이 울리지 않았다");
        assert!(ran.try_recv().is_ok(), "일을 마치기 전에 벨이 울렸다");
    }

    #[test]
    /// Stopping waits for the job under way, then drops the installs still queued along with their
    /// temporary files.
    fn stopping_drops_the_installs_still_queued() {
        let root = ScratchDir::new();
        let installer = Installer::start().unwrap();
        let _held = installer.hold();
        let handle = Arc::new(RootHandle::open(&root).unwrap());
        let outcome = installer
            .install(TempUpload::create(handle, "up.bin", false).unwrap())
            .unwrap();
        assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 1);
        drop(installer);
        assert!(outcome.try_recv().is_err(), "멈춘 뒤에 업로드를 옮겼다");
        assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 0);
    }
}
