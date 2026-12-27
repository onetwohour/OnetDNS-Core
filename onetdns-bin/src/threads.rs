//! Threads a generation starts: sleeps that end on their stop signal, groups of jobs stopped
//! together, and joining them when the generation ends.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{JoinHandle, Thread};
use std::time::Duration;

use onetdns_core::{MutexExt, Uptime};

/// A thread started ahead of its job, so that starting the job cannot fail. Dropped without a job,
/// it ends.
pub(crate) struct ReadyThread {
    start: SyncSender<Box<dyn FnOnce() + Send>>,
    thread: JoinHandle<()>,
}

impl ReadyThread {
    pub(crate) fn spawn(name: &str) -> std::io::Result<Self> {
        let (start, jobs) = sync_channel::<Box<dyn FnOnce() + Send>>(1);
        let thread = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                if let Ok(job) = jobs.recv() {
                    job();
                }
            })?;
        Ok(Self { start, thread })
    }

    pub(crate) fn start(self, job: impl FnOnce() + Send + 'static) -> JoinHandle<()> {
        // The thread is waiting for this alone, so it is there to take it.
        let _ = self.start.send(Box::new(job));
        self.thread
    }
}

/// Holds every thread a generation started, to stop them together.
pub(crate) struct ServiceCleanup {
    shutdown: Arc<AtomicBool>,
    threads: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl ServiceCleanup {
    pub(crate) fn new(shutdown: Arc<AtomicBool>) -> Self {
        Self {
            shutdown,
            threads: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn track(&self, thread: JoinHandle<()>) {
        track_service_thread(&self.threads, thread);
    }

    pub(crate) fn tracker(&self) -> Arc<Mutex<Vec<JoinHandle<()>>>> {
        self.threads.clone()
    }

    /// Signals shutdown and waits for every thread; otherwise a listener still holding its port
    /// meets the next generation binding the same port.
    pub(crate) fn shutdown_and_join(&self) {
        raise(&self.shutdown);
        loop {
            let threads = std::mem::take(&mut *self.threads.lock_recover());
            if threads.is_empty() {
                break;
            }
            for thread in threads {
                let _ = thread.join();
            }
        }
    }
}

impl Drop for ServiceCleanup {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

pub(crate) fn track_service_thread(
    threads: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    thread: JoinHandle<()>,
) {
    threads.lock_recover().push(thread);
}

/// Longest a sleeping job waits between looks at its clock and its stop signal: a wait does not
/// count time suspended, and a signal set without `raise` wakes nothing.
pub(crate) const SHUTDOWN_POLL: Duration = Duration::from_millis(500);

/// Jobs asleep until a signal, each under the address of a signal it watches.
static SLEEPERS: Mutex<Vec<(usize, Waker)>> = Mutex::new(Vec::new());

/// A thread asleep in `sleep_or` or `wait_for_any` is unparked; a job that waits on sockets has
/// its bell rung.
#[derive(Clone)]
enum Waker {
    Thread(Thread),
    Bell(SocketAddr),
}

impl Waker {
    fn wake(&self) {
        match self {
            Waker::Thread(thread) => thread.unpark(),
            Waker::Bell(bell) => onetdns_core::poll::ring(*bell),
        }
    }

    fn is(&self, other: &Waker) -> bool {
        match (self, other) {
            (Waker::Thread(a), Waker::Thread(b)) => a.id() == b.id(),
            (Waker::Bell(a), Waker::Bell(b)) => a == b,
            _ => false,
        }
    }
}

fn id(signal: &AtomicBool) -> usize {
    signal as *const AtomicBool as usize
}

/// Sets `signal` and wakes the jobs asleep on it; a signal set any other way never ends
/// `wait_for_any`. A sleeper registers before it looks at its signals, so it either sees the signal
/// or is woken.
pub(crate) fn raise(signal: &AtomicBool) {
    signal.store(true, Ordering::SeqCst);
    let id = id(signal);
    for (_, waker) in SLEEPERS.lock_recover().iter().filter(|(on, _)| *on == id) {
        waker.wake();
    }
}

/// A job asleep on its signals while held: `raise` on any of them wakes it.
pub(crate) struct Sleeper(Waker);

impl Sleeper {
    /// For a job that waits on sockets along with `bell`.
    pub(crate) fn bell(bell: SocketAddr, signals: &[&AtomicBool]) -> Self {
        Self::on(signals, Waker::Bell(bell))
    }

    fn thread(signals: &[&AtomicBool]) -> Self {
        Self::on(signals, Waker::Thread(std::thread::current()))
    }

    fn on(signals: &[&AtomicBool], waker: Waker) -> Self {
        let mut sleepers = SLEEPERS.lock_recover();
        sleepers.extend(signals.iter().map(|signal| (id(signal), waker.clone())));
        Self(waker)
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        SLEEPERS
            .lock_recover()
            .retain(|(_, waker)| !waker.is(&self.0));
    }
}

/// Waits until one of `signals` is set; their setters must use `raise`.
pub(crate) fn wait_for_any(signals: &[&AtomicBool]) {
    let _sleeper = Sleeper::thread(signals);
    while !signals.iter().any(|signal| signal.load(Ordering::Acquire)) {
        std::thread::park();
    }
}

/// Returns early on shutdown.
pub(crate) fn sleep_or_shutdown(secs: u64, shutdown: &AtomicBool) -> bool {
    sleep_or(Duration::from_secs(secs), &[shutdown])
}

/// Sleeps `time` on the uptime clock, so time spent suspended counts. Returns true as soon as one
/// of `signals` is set.
pub(crate) fn sleep_or(time: Duration, signals: &[&AtomicBool]) -> bool {
    let until = Uptime::now() + time;
    let _sleeper = Sleeper::thread(signals);
    loop {
        if signals.iter().any(|signal| signal.load(Ordering::Relaxed)) {
            return true;
        }
        let left = until.saturating_duration_since(Uptime::now());
        if left.is_zero() {
            return false;
        }
        std::thread::park_timeout(left.min(SHUTDOWN_POLL));
    }
}

/// Background jobs stopped together. A job's stop signal is registered under a key, and its thread
/// is kept under a name and joined when the job retires, so a job never overlaps the one replacing
/// it. `retire(name)` stops the keys `name|...`.
#[derive(Default)]
pub(crate) struct JobGroup {
    signals: Mutex<Vec<(String, Arc<AtomicBool>)>>,
    threads: KeptThreads,
}

impl JobGroup {
    /// Locks the stop signals, so a change made in several steps does not interleave with another.
    pub(crate) fn lock(&self) -> JobGroupLock<'_> {
        JobGroupLock {
            signals: self.signals.lock_recover(),
            threads: &self.threads,
        }
    }

    /// Keeps `thread` to join when its job retires. A thread already kept as `name` is joined
    /// first, so its job must already be stopped.
    pub(crate) fn keep(&self, name: &str, thread: JoinHandle<()>) {
        self.threads.keep(name, thread);
    }

    /// Stops the jobs registered as `name|...` and waits for the thread kept as `name`. Returns
    /// whether any was registered.
    pub(crate) fn retire(&self, name: &str) -> bool {
        let prefix = format!("{name}|");
        let stopped = self.lock().stop_where(|key| key.starts_with(&prefix));
        self.threads.join(name);
        !stopped.is_empty()
    }

    /// Stops every job and waits for every thread kept. Nothing stays registered, so starting the
    /// group again starts every job.
    pub(crate) fn retire_all(&self) {
        self.lock().stop_where(|_| true);
        self.threads.join_all();
    }

    /// Stops every job without waiting and registers `stop` as the one signal of the jobs that
    /// replace them; `None` only stops.
    pub(crate) fn replace_all(&self, stop: Option<Arc<AtomicBool>>) {
        let mut jobs = self.lock();
        jobs.stop_where(|_| true);
        if let Some(stop) = stop {
            jobs.register("replacement".to_string(), stop);
        }
    }

    /// Retires every job, then registers and returns the stop signal for the jobs started next.
    pub(crate) fn restart(&self) -> Arc<AtomicBool> {
        self.retire_all();
        let stop = Arc::new(AtomicBool::new(false));
        self.replace_all(Some(stop.clone()));
        stop
    }
}

/// A [`JobGroup`] with its stop signals locked.
pub(crate) struct JobGroupLock<'a> {
    signals: MutexGuard<'a, Vec<(String, Arc<AtomicBool>)>>,
    threads: &'a KeptThreads,
}

impl JobGroupLock<'_> {
    pub(crate) fn contains(&self, key: &str) -> bool {
        self.signals.iter().any(|(have, _)| have == key)
    }

    pub(crate) fn register(&mut self, key: String, stop: Arc<AtomicBool>) {
        self.signals.push((key, stop));
    }

    /// Stops the jobs whose key `pick` selects, without waiting, and returns their keys.
    pub(crate) fn stop_where(&mut self, pick: impl Fn(&str) -> bool) -> Vec<String> {
        let mut stopped = Vec::new();
        self.signals.retain(|(key, stop)| {
            let picked = pick(key);
            if picked {
                raise(stop);
                stopped.push(key.clone());
            }
            !picked
        });
        stopped
    }

    /// Waits for the thread kept as `name`; its job must already be stopped.
    pub(crate) fn join(&self, name: &str) {
        self.threads.join(name);
    }

    /// [`JobGroup::keep`] while the lock is held.
    pub(crate) fn keep(&self, name: &str, thread: JoinHandle<()>) {
        self.threads.keep(name, thread);
    }
}

/// Threads by name; each is joined only after its job is stopped.
#[derive(Default)]
struct KeptThreads(Mutex<HashMap<String, JoinHandle<()>>>);

impl KeptThreads {
    fn join(&self, name: &str) {
        let thread = self.0.lock_recover().remove(name);
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }

    fn keep(&self, name: &str, thread: JoinHandle<()>) {
        self.join(name);
        self.0.lock_recover().insert(name.to_string(), thread);
    }

    fn join_all(&self) {
        let threads: Vec<_> = self.0.lock_recover().drain().collect();
        for (_, thread) in threads {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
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
        let sleeper =
            std::thread::spawn(move || assert!(sleep(), "멈추라는 신호에 깨어나야 합니다"));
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
}
