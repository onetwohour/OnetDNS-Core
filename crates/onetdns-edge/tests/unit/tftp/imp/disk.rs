use super::super::{RootHandle, TempUpload};
use super::*;
use onetdns_core::poll::Bell;
use onetdns_core::test_scratch::ScratchDir;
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
