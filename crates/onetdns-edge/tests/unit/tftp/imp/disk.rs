use super::super::{RootHandle, TempUpload};
use super::*;
use onetdns_core::poll::readable;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_time::{wait_until, WAIT};

impl<T: Send + 'static> Disk<T> {
    /// Ends when the sender is used or dropped, so a failing test does not hang.
    pub(crate) fn hold(&self) -> Sender<()> {
        let (release, held) = mpsc::channel::<()>();
        let stopping = self.stopping.clone();
        let wait = std::time::Duration::from_millis(1);
        let busy = move || {
            while !stopping.load(Ordering::Relaxed)
                && held.recv_timeout(wait) == Err(mpsc::RecvTimeoutError::Timeout)
            {}
        };
        let jobs = self.jobs.as_ref().unwrap();
        jobs.send(Box::new(busy)).unwrap();
        release
    }
}

fn disk<T: Send + 'static>() -> Disk<T> {
    Disk::start("tftp-test", Arc::new(Mailbox::new().unwrap())).unwrap()
}

fn report<T>(reports: &Mailbox<Report<T>>) -> Vec<Report<T>> {
    let woken = readable(reports.waker(), WAIT).unwrap();
    assert!(woken, "일이 끝났는데 서버를 깨우지 않았다");
    let mut ended = Vec::new();
    reports.collect(&mut ended);
    ended
}

#[test]
fn each_job_is_reported_even_when_it_did_not_finish() {
    let disk = disk();
    let reports = disk.reports.clone();
    disk.run(3, || 'a');
    assert_eq!(report(&reports), [(3, Some('a'))]);
    disk.run(5, || panic!("시험이 일부러 낸 패닉"));
    assert_eq!(report(&reports), [(5, None)]);
    let thread = disk.thread.as_ref().unwrap();
    wait_until(
        "패닉한 디스크 스레드가 끝나지 않았다",
        || thread.is_finished(),
    );
    disk.run(4, || 'b');
    assert_eq!(
        report(&reports),
        [(4, None)],
        "디스크 스레드가 멈춘 뒤의 일을 알리지 않았다"
    );
}

#[test]
fn stopping_drops_the_jobs_still_queued() {
    let root = ScratchDir::new();
    let disk = disk();
    let reports = disk.reports.clone();
    let _held = disk.hold();
    let handle = Arc::new(RootHandle::open(&root).unwrap());
    let upload = TempUpload::create(handle, "up.bin", false).unwrap();
    disk.run(0, move || upload.commit().is_ok());
    assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 1);
    drop(disk);
    assert_eq!(report(&reports), [(0, None)], "멈춘 뒤에 업로드를 옮겼다");
    assert_eq!(std::fs::read_dir(&*root).unwrap().count(), 0);
}
