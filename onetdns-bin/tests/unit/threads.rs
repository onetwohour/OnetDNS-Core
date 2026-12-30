use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// A job that keeps running for a while after its stop signal, then marks itself done.
fn slow_job(stop: Arc<Signal>, done: Arc<AtomicBool>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        assert!(stop.sleep(crate::testing::WAIT), "never told to stop");
        std::thread::sleep(Duration::from_millis(200));
        done.store(true, Ordering::Release);
    })
}

#[test]
/// Restart hooks retire the group and keep the new thread by name, so a job never overlaps the
/// one it replaces, and retiring the group returns only once its jobs have ended.
fn a_group_stops_and_waits_for_the_jobs_it_keeps() {
    let jobs = JobGroup::default();
    let first = Arc::new(AtomicBool::new(false));
    jobs.keep("job", slow_job(jobs.restart(), first.clone()));

    jobs.retire_all();
    assert!(
        first.load(Ordering::Acquire),
        "retiring returned before the job ended"
    );

    let second = Arc::new(AtomicBool::new(false));
    jobs.keep("job", slow_job(jobs.restart(), second.clone()));
    let third = Arc::new(AtomicBool::new(false));
    let next = Arc::<Signal>::default();
    jobs.replace_all(Some(next.clone()));
    jobs.keep("job", slow_job(next, third.clone()));
    assert!(
        second.load(Ordering::Acquire),
        "the replaced job was still running"
    );

    jobs.retire_all();
    assert!(
        third.load(Ordering::Acquire),
        "retiring returned before the job ended"
    );
}

#[test]
fn service_cleanup_signals_and_joins_tracked_threads() {
    let shutdown = Arc::<Signal>::default();
    let finished = Arc::new(AtomicBool::new(false));
    let late_finished = Arc::new(AtomicBool::new(false));
    let cleanup = ServiceCleanup::new(shutdown.clone());
    let tracker = cleanup.tracker();
    let worker_shutdown = shutdown.clone();
    let worker_finished = finished.clone();
    let worker_late_finished = late_finished.clone();
    cleanup.track(std::thread::spawn(move || {
        assert!(
            worker_shutdown.sleep(crate::testing::WAIT),
            "never told to stop"
        );
        std::thread::sleep(Duration::from_millis(50));
        worker_finished.store(true, Ordering::SeqCst);
        track_service_thread(
            &tracker,
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(20));
                worker_late_finished.store(true, Ordering::SeqCst);
            }),
        );
    }));

    let started = std::time::Instant::now();
    drop(cleanup);
    assert!(finished.load(Ordering::SeqCst));
    assert!(late_finished.load(Ordering::SeqCst));
    assert!(started.elapsed() >= Duration::from_millis(50));
    assert!(started.elapsed() < Duration::from_secs(1));
}
