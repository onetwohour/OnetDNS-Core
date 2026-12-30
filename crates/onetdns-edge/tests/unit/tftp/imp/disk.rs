use super::super::{RootHandle, TempUpload};
use super::*;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::woken;
use std::time::Duration;

impl Disk {
    /// Holds the thread on a job until the sender returned is used or dropped, or the thread
    /// stops, so a test that fails while holding it still ends.
    pub(crate) fn hold(&self) -> Sender<()> {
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

#[test]
fn each_job_wakes_the_server_once_done() {
    let waker = Arc::new(Waker::new().unwrap());
    let disk = Disk::start("tftp-test", waker.clone()).unwrap();
    let ran = disk.run(|| ());
    let woken = woken(&waker, Duration::from_secs(5));
    assert!(woken, "일을 마쳤는데 서버를 깨우지 않았다");
    assert!(ran.try_recv().is_ok(), "일을 마치기 전에 서버를 깨웠다");
}

#[test]
/// Stopping waits for the job under way, then drops the jobs still queued along with what they
/// hold, such as an upload and its temporary file.
fn stopping_drops_the_jobs_still_queued() {
    let root = ScratchDir::new();
    let disk = Disk::start("tftp-test", Arc::new(Waker::new().unwrap())).unwrap();
    let _held = disk.hold();
    let handle = Arc::new(RootHandle::open(&root).unwrap());
    let upload = TempUpload::create(handle, "up.bin", false).unwrap();
    let outcome = disk.run(move || upload.commit());
    assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 1);
    drop(disk);
    assert!(outcome.try_recv().is_err(), "멈춘 뒤에 업로드를 옮겼다");
    assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 0);
}
