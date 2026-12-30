use super::*;

/// A job that keeps running for a while after its stop signal, then marks itself done.
fn slow_job(stop: Arc<AtomicBool>, done: Arc<AtomicBool>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(200));
        done.store(true, Ordering::Release);
    })
}

#[test]
fn a_sleep_lasts_its_time_and_a_stop_wakes_it_within_a_poll() {
    let stop = Arc::new(AtomicBool::new(false));
    let started = Uptime::now();
    assert!(
        !sleep_or_shutdown(1, &stop),
        "종료 신호가 없으면 다 자고 false 를 돌려줘야 합니다"
    );
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "정한 시간을 채우기 전에 깨면 안 됩니다: {:?}",
        started.elapsed()
    );

    let stopper = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            stop.store(true, Ordering::Relaxed);
        })
    };
    let started = Uptime::now();
    let stopped = sleep_or_shutdown(5, &stop);
    let slept = started.elapsed();
    stopper.join().unwrap();
    assert!(
        stopped,
        "자는 동안 종료 신호가 오면 true 를 돌려줘야 합니다"
    );
    // 100 ms to the signal and one poll; the rest is slack for a loaded machine.
    assert!(
        slept < SHUTDOWN_POLL * 3,
        "종료 신호가 오면 한 번의 SHUTDOWN_POLL 안에 깨어나야 합니다: {slept:?}"
    );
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
    let next = Arc::new(AtomicBool::new(false));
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
/// The dashboard listeners `control` and `control-https` share a group; retiring one must
/// leave the other running.
fn retiring_a_name_stops_only_its_own_jobs() {
    let jobs = JobGroup::default();
    let mine = Arc::new(AtomicBool::new(false));
    let other = Arc::new(AtomicBool::new(false));
    jobs.lock().register("control|a".to_string(), mine.clone());
    jobs.lock()
        .register("control-https|a".to_string(), other.clone());

    assert!(jobs.retire("control"));
    assert!(mine.load(Ordering::Acquire));
    assert!(!other.load(Ordering::Acquire));
    assert!(!jobs.retire("control"));
}

#[test]
fn service_cleanup_signals_and_joins_tracked_threads() {
    let shutdown = Arc::new(AtomicBool::new(false));
    let finished = Arc::new(AtomicBool::new(false));
    let late_finished = Arc::new(AtomicBool::new(false));
    let cleanup = ServiceCleanup::new(shutdown.clone());
    let tracker = cleanup.tracker();
    let worker_shutdown = shutdown.clone();
    let worker_finished = finished.clone();
    let worker_late_finished = late_finished.clone();
    cleanup.track(std::thread::spawn(move || {
        while !worker_shutdown.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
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

/// How long `stop` takes once a job has slept 100 ms of an hour. A sleeper left to its poll
/// would take most of `SHUTDOWN_POLL`.
fn time_to_stop(
    sleep: impl FnOnce() -> bool + Send + 'static,
    stop: impl FnOnce(JoinHandle<()>),
) -> Duration {
    let sleeper = std::thread::spawn(move || assert!(sleep(), "멈추라는 신호에 깨어나야 합니다"));
    std::thread::sleep(Duration::from_millis(100));
    let started = std::time::Instant::now();
    stop(sleeper);
    started.elapsed()
}

#[test]
fn a_stop_wakes_the_jobs_asleep_on_it_at_once() {
    let jobs = Arc::new(JobGroup::default());
    let retire = jobs.restart();
    let shutdown = Arc::new(AtomicBool::new(false));
    let retired = {
        let shutdown = shutdown.clone();
        let jobs = jobs.clone();
        time_to_stop(
            move || sleep_or(Duration::from_secs(3600), &[&shutdown, &retire]),
            move |sleeper| {
                jobs.keep("sleeper", sleeper);
                jobs.retire_all();
            },
        )
    };
    let cleanup = ServiceCleanup::new(shutdown.clone());
    let cleaned = time_to_stop(
        move || sleep_or_shutdown(3600, &shutdown),
        move |sleeper| {
            cleanup.track(sleeper);
            drop(cleanup);
        },
    );
    let signal = Arc::new(AtomicBool::new(false));
    let waited = {
        let waiting = signal.clone();
        time_to_stop(
            move || {
                wait_for_any(&[&AtomicBool::new(false), &waiting]);
                true
            },
            move |waiter| {
                raise(&signal);
                crate::testing::wait_until(
                    "신호만 기다리는 스레드가 깨지 않았습니다",
                    || waiter.is_finished(),
                );
                waiter.join().unwrap();
            },
        )
    };
    assert!(
        retired.max(cleaned).max(waited) < SHUTDOWN_POLL / 2,
        "멈추라는 신호를 켜면 기다리지 않고 깨워야 합니다: {retired:?}, {cleaned:?}, {waited:?}"
    );
}

#[test]
fn a_job_waiting_on_sockets_hears_only_its_own_stop_on_its_bell() {
    let bell = onetdns_core::poll::Bell::new().unwrap();
    let (mine, other) = (AtomicBool::new(false), AtomicBool::new(false));
    // A ring that came would be readable at once; the short wait only bounds a silent one.
    let rung = |wait| onetdns_core::poll::readable(bell.socket(), wait).unwrap();
    let sleeper = Sleeper::bell(bell.addr(), &[&mine]);
    raise(&other);
    assert!(
        !rung(Duration::from_millis(100)),
        "다른 작업의 신호로는 이 작업을 깨우지 않아야 합니다"
    );
    raise(&mine);
    assert!(
        rung(Duration::from_secs(5)),
        "자기 신호로는 작업을 깨워야 합니다"
    );
    bell.drain();
    drop(sleeper);
    raise(&mine);
    assert!(
        !rung(Duration::from_millis(100)),
        "등록을 푼 작업은 더 깨우지 않아야 합니다"
    );
}

#[test]
fn a_job_that_wakes_leaves_nothing_registered() {
    let stop = AtomicBool::new(false);
    let registered = || {
        SLEEPERS
            .lock_recover()
            .iter()
            .any(|(on, _)| *on == id(&stop))
    };
    assert!(!sleep_or_shutdown(0, &stop));
    stop.store(true, Ordering::Relaxed);
    wait_for_any(&[&stop]);
    assert!(!registered(), "깨어난 작업은 등록에서 빠져야 합니다");
}
