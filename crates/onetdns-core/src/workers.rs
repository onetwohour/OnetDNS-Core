//! Threads started to wait on upstreams: workers a pool adds while all of its own are busy, and
//! threads that run one exchange each. Outsiders decide how many queries wait, so the process
//! bounds these threads together.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::places::{Place, Places};

/// std's default thread stack, the one base workers resolve on.
pub const STACK_BYTES: usize = 2 << 20;

/// How long an extra worker stays without work: shorter starts threads for every burst, longer
/// keeps a burst's stacks after it.
pub const IDLE: Duration = Duration::from_secs(30);

static RUNNING: Places = Places::new();

/// Extra workers the process may run at once. Each may grow its stack to `STACK_BYTES` and waits
/// on at least one upstream socket, so the smaller of the two shares bounds them.
pub fn limit() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let stacks = crate::memory::Holder::ExtraWorkers.bytes() / STACK_BYTES;
        stacks.min(crate::upstream::limit())
    })
}

/// The place of one extra worker; dropping it gives the place back.
#[must_use]
pub struct Extra {
    _place: Place<'static>,
}

impl Extra {
    /// None while the process runs as many extra workers as it may.
    pub fn try_new() -> Option<Self> {
        RUNNING.take(limit()).map(|place| Self { _place: place })
    }
}

type Job = Box<dyn FnOnce() + Send>;

/// Threads that start in free `Extra` places while none of them is idle, and leave after `IDLE`
/// without work. A job no thread is free for goes back to its caller rather than into a queue:
/// queued behind busy threads, it could start after whoever waits on it stopped waiting.
pub struct Pool {
    name: &'static str,
    idle_for: Duration,
    place: fn() -> Option<Extra>,
    state: Mutex<State>,
    ready: Condvar,
}

struct State {
    /// Handed to idle threads that have not taken them yet.
    jobs: VecDeque<Job>,
    /// Threads waiting for a job, and ones still starting.
    idle: usize,
}

impl Pool {
    /// No threads until the first job.
    pub const fn new(name: &'static str) -> Self {
        Self::taking(name, IDLE, Extra::try_new)
    }

    /// Threads take their places from `place` and leave after `idle_for` without work.
    const fn taking(name: &'static str, idle_for: Duration, place: fn() -> Option<Extra>) -> Self {
        Self {
            name,
            idle_for,
            place,
            state: Mutex::new(State {
                jobs: VecDeque::new(),
                idle: 0,
            }),
            ready: Condvar::new(),
        }
    }

    /// Runs `job` on an idle thread, or on a new one in a free `Extra` place. Gives `job` back when
    /// neither is to be had.
    pub fn try_run<F>(&'static self, job: F) -> Result<(), F>
    where
        F: FnOnce() + Send + 'static,
    {
        let mut state = self.lock();
        if state.idle <= state.jobs.len() {
            let Some(extra) = (self.place)() else {
                return Err(job);
            };
            if !self.start(extra) {
                return Err(job);
            }
            state.idle += 1;
        }
        state.jobs.push_back(Box::new(job));
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    /// The caller holds the lock, so the thread counts as idle before it can look for work.
    fn start(&'static self, extra: Extra) -> bool {
        let started = std::thread::Builder::new()
            .name(self.name.into())
            .stack_size(STACK_BYTES)
            .spawn(move || {
                self.work();
                drop(extra);
            });
        let Err(error) = started else {
            return true;
        };
        // Only every power-of-two failure, so running out of threads does not flood the log.
        static FAILURES: AtomicU64 = AtomicU64::new(0);
        let count = FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            crate::warn!(event = "workers.start_failed", pool = self.name, count, %error, "Could not start a worker thread; its job went back to the caller");
        }
        false
    }

    /// Takes jobs until none comes for `idle_for`. A job's panic ends only that job.
    fn work(&self) {
        let mut state = self.lock();
        loop {
            let leave_at = Instant::now() + self.idle_for;
            let job = loop {
                if let Some(job) = state.jobs.pop_front() {
                    break Some(job);
                }
                let left = leave_at.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break None;
                }
                state = self
                    .ready
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            };
            state.idle -= 1;
            let Some(job) = job else {
                return;
            };
            drop(state);
            let _ = crate::isolation::catch_request(job);
            state = self.lock();
            state.idle += 1;
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    use super::*;

    /// Pools here take their places from their own `Places`, so they share none with other tests.
    const PLACES: usize = 4;

    /// True once `done` holds, false after five seconds.
    fn eventually(done: impl Fn() -> bool) -> bool {
        let give_up = Instant::now() + Duration::from_secs(5);
        while !done() {
            if Instant::now() >= give_up {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    /// Holds the jobs that wait on it until it opens.
    #[derive(Default)]
    struct Gate {
        open: Mutex<bool>,
        opened: Condvar,
    }

    impl Gate {
        fn wait(&self) {
            let open = self.open.lock().unwrap();
            let _ = self
                .opened
                .wait_timeout_while(open, Duration::from_secs(5), |open| !*open);
        }

        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.opened.notify_all();
        }
    }

    static BUSY_PLACES: Places = Places::new();
    static BUSY: Pool = Pool::taking("test-busy", IDLE, || {
        BUSY_PLACES
            .take(PLACES)
            .map(|place| Extra { _place: place })
    });

    #[test]
    /// Queued behind a busy thread, a job could start after whoever waits on it stopped waiting.
    fn a_job_finding_every_thread_busy_gets_a_new_one_or_goes_back() {
        let gate = Arc::new(Gate::default());
        let running = Arc::new(AtomicUsize::new(0));
        for _ in 0..PLACES {
            let (gate, running) = (gate.clone(), running.clone());
            let ran = BUSY.try_run(move || {
                running.fetch_add(1, Ordering::SeqCst);
                gate.wait();
            });
            assert!(ran.is_ok(), "빈 자리가 있는데 작업을 돌려줬습니다");
        }
        let at_once = eventually(|| running.load(Ordering::SeqCst) == PLACES);
        let handed_back = BUSY.try_run(|| {}).is_err();
        let queued = BUSY.lock().jobs.len();
        gate.open();
        assert!(at_once, "기다리는 작업마다 스레드가 하나씩 붙지 않았습니다");
        assert!(handed_back, "쉬는 스레드도 자리도 없는데 작업을 받았습니다");
        assert_eq!(queued, 0, "받지 않은 작업이 대기열에 남았습니다");
    }

    static RESTING_PLACES: Places = Places::new();
    static RESTING: Pool = Pool::taking("test-resting", Duration::from_millis(20), || {
        RESTING_PLACES
            .take(PLACES)
            .map(|place| Extra { _place: place })
    });

    #[test]
    fn threads_leave_after_idling_and_start_again_for_new_work() {
        let done = Arc::new(AtomicUsize::new(0));
        for _ in 0..PLACES {
            let done = done.clone();
            let ran = RESTING.try_run(move || {
                done.fetch_add(1, Ordering::SeqCst);
            });
            assert!(ran.is_ok());
        }
        assert!(eventually(|| done.load(Ordering::SeqCst) == PLACES));
        let every_place_back = || {
            let held: Vec<_> = std::iter::from_fn(|| RESTING_PLACES.take(PLACES)).collect();
            held.len() == PLACES
        };
        assert!(
            eventually(every_place_back),
            "쉬는 스레드가 떠나지 않았습니다"
        );

        let again = done.clone();
        assert!(RESTING
            .try_run(move || {
                again.fetch_add(1, Ordering::SeqCst);
            })
            .is_ok());
        assert!(eventually(|| done.load(Ordering::SeqCst) == PLACES + 1));
    }

    static LONE_PLACE: Places = Places::new();
    static LONE: Pool = Pool::taking("test-lone", IDLE, || {
        LONE_PLACE.take(1).map(|place| Extra { _place: place })
    });

    #[test]
    fn a_job_that_panics_ends_only_itself() {
        let ran_on = Arc::new(Mutex::new(Vec::new()));
        let record = ran_on.clone();
        let ran = LONE.try_run(move || {
            record.lock().unwrap().push(std::thread::current().id());
            panic!("시험용 패닉");
        });
        assert!(ran.is_ok());
        assert!(eventually(|| {
            LONE.lock().idle == 1 && ran_on.lock().unwrap().len() == 1
        }));

        let record = ran_on.clone();
        let ran = LONE.try_run(move || record.lock().unwrap().push(std::thread::current().id()));
        assert!(ran.is_ok());
        assert!(eventually(|| ran_on.lock().unwrap().len() == 2));
        let ran_on = ran_on.lock().unwrap();
        assert_eq!(ran_on[0], ran_on[1], "패닉한 작업이 스레드를 끝냈습니다");
    }
}
