//! Worker threads that ask several upstreams at once.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use onetdns_core::workers::{self, Extra};

type ParallelJob = Box<dyn FnOnce() + Send + 'static>;

static PARALLEL_EXECUTOR: OnceLock<ParallelExecutor> = OnceLock::new();

struct ParallelQueue {
    jobs: VecDeque<ParallelJob>,
}

/// Grows with demand and empties when idle.
struct ParallelExecutorShared {
    queue: Mutex<ParallelQueue>,
    ready: Condvar,
    live: AtomicUsize,
    /// Workers free to take a job, including ones still starting.
    idle: AtomicUsize,
    next_worker: AtomicUsize,
}

/// Worker pool for the Parallel strategy. Each worker holds a `workers::Extra` place, so these
/// threads count with the process's other extra workers. A job no worker is free for is refused,
/// not queued.
struct ParallelExecutor {
    shared: Arc<ParallelExecutorShared>,
    idle_timeout: Duration,
}

impl ParallelExecutor {
    /// No threads until the first job.
    fn new(idle_timeout: Duration) -> Self {
        Self {
            shared: Arc::new(ParallelExecutorShared {
                queue: Mutex::new(ParallelQueue {
                    jobs: VecDeque::new(),
                }),
                ready: Condvar::new(),
                live: AtomicUsize::new(0),
                idle: AtomicUsize::new(0),
                next_worker: AtomicUsize::new(0),
            }),
            idle_timeout,
        }
    }

    /// The caller must hold the queue lock. The worker keeps `extra` until it leaves.
    fn spawn_worker_locked(&self, extra: Extra) -> bool {
        let index = self.shared.next_worker.fetch_add(1, Ordering::Relaxed);
        self.shared.live.fetch_add(1, Ordering::Relaxed);
        self.shared.idle.fetch_add(1, Ordering::Relaxed);
        let shared = self.shared.clone();
        let idle_timeout = self.idle_timeout;
        match std::thread::Builder::new()
            .name(format!("onetdns-forward-parallel-{index}"))
            .stack_size(workers::STACK_BYTES)
            .spawn(move || {
                parallel_worker_loop(shared, idle_timeout);
                drop(extra);
            }) {
            Ok(_) => true,
            Err(error) => {
                self.shared.live.fetch_sub(1, Ordering::Relaxed);
                self.shared.idle.fetch_sub(1, Ordering::Relaxed);
                /// Logs only samples, so repeated resource exhaustion does not exhaust the log too.
                static FAILURES: AtomicUsize = AtomicUsize::new(0);
                let count = FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
                if count.is_power_of_two() {
                    onetdns_core::warn!(event = "forward.parallel_worker_start_failed", index, count, %error, "Could not start parallel upstream query workers; handling those queries sequentially");
                }
                false
            }
        }
    }

    /// Hands `job` to an idle worker, or to a new one in a free `Extra` place. False when neither
    /// is to be had; the caller then runs the job itself.
    fn try_submit(&self, job: ParallelJob) -> bool {
        self.try_submit_in(job, Extra::try_new)
    }

    /// `try_submit`, with `place` giving the place a new worker needs.
    fn try_submit_in(&self, job: ParallelJob, place: impl FnOnce() -> Option<Extra>) -> bool {
        let mut queue = self
            .shared
            .queue
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.shared.idle.load(Ordering::Relaxed) <= queue.jobs.len() {
            let Some(extra) = place() else {
                return false;
            };
            if !self.spawn_worker_locked(extra) {
                return false;
            }
        }
        queue.jobs.push_back(job);
        drop(queue);
        self.shared.ready.notify_one();
        true
    }
}

/// A job's panic is contained to that job; the worker takes the next one.
fn parallel_worker_loop(shared: Arc<ParallelExecutorShared>, idle_timeout: Duration) {
    loop {
        let job = {
            let mut queue = shared
                .queue
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            loop {
                if let Some(job) = queue.jobs.pop_front() {
                    shared.idle.fetch_sub(1, Ordering::Relaxed);
                    break job;
                }
                let (next, wait) = shared
                    .ready
                    .wait_timeout(queue, idle_timeout)
                    .unwrap_or_else(|error| error.into_inner());
                queue = next;
                if wait.timed_out() && queue.jobs.is_empty() {
                    shared.idle.fetch_sub(1, Ordering::Relaxed);
                    shared.live.fetch_sub(1, Ordering::Relaxed);
                    return;
                }
            }
        };
        let _ = onetdns_core::isolation::catch_request(job);
        shared.idle.fetch_add(1, Ordering::Relaxed);
    }
}

fn parallel_executor() -> &'static ParallelExecutor {
    PARALLEL_EXECUTOR.get_or_init(|| ParallelExecutor::new(onetdns_core::workers::IDLE))
}

/// False when no worker is free for it; the caller runs the job itself.
pub(crate) fn submit_parallel_job<F>(job: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    parallel_executor().try_submit(Box::new(job))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wait_until;

    #[test]
    fn every_waiting_job_gets_a_worker_and_idle_ones_retire() {
        // Well under `workers::limit()`, whose places the crate's other tests share.
        const JOBS: usize = 32;
        let executor = ParallelExecutor::new(Duration::from_millis(20));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let running = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        for _ in 0..JOBS {
            let (gate, running, completed) = (gate.clone(), running.clone(), completed.clone());
            assert!(executor.try_submit(Box::new(move || {
                running.fetch_add(1, Ordering::SeqCst);
                let (open, opened) = &*gate;
                let open = open.lock().unwrap_or_else(|error| error.into_inner());
                let _ = opened.wait_timeout_while(open, Duration::from_secs(5), |open| !*open);
                completed.fetch_add(1, Ordering::SeqCst);
            })));
        }

        let all_at_once = wait_until(Duration::from_secs(5), || {
            running.load(Ordering::SeqCst) == JOBS
        });
        let live = executor.shared.live.load(Ordering::SeqCst);
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        assert!(all_at_once, "기다리는 작업마다 워커가 하나씩 붙어야 합니다");
        assert_eq!(live, JOBS, "작업보다 워커를 더 띄우면 안 됩니다");
        assert!(wait_until(Duration::from_secs(5), || {
            completed.load(Ordering::SeqCst) == JOBS
        }));
        assert!(wait_until(Duration::from_secs(5), || {
            executor.shared.live.load(Ordering::SeqCst) == 0
        }));
        assert_eq!(executor.shared.idle.load(Ordering::SeqCst), 0);

        let restarted = Arc::new(AtomicUsize::new(0));
        let job_restarted = restarted.clone();
        assert!(executor.try_submit(Box::new(move || {
            job_restarted.fetch_add(1, Ordering::SeqCst);
        })));
        assert!(wait_until(Duration::from_secs(1), || {
            restarted.load(Ordering::SeqCst) == 1
        }));
        assert!(executor.shared.live.load(Ordering::SeqCst) <= 1);
    }

    #[test]
    fn parallel_executor_isolates_job_panics() {
        let executor = ParallelExecutor::new(Duration::from_secs(1));
        let panicked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let job_panicked = panicked.clone();
        assert!(executor.try_submit(Box::new(move || {
            job_panicked.store(true, Ordering::SeqCst);
            panic!("parallel job");
        })));
        assert!(wait_until(Duration::from_secs(1), || {
            panicked.load(Ordering::SeqCst) && executor.shared.idle.load(Ordering::SeqCst) == 1
        }));
        let completed = Arc::new(AtomicUsize::new(0));
        let job_completed = completed.clone();
        assert!(executor.try_submit(Box::new(move || {
            job_completed.fetch_add(1, Ordering::SeqCst);
        })));
        assert!(wait_until(Duration::from_secs(1), || {
            completed.load(Ordering::SeqCst) == 1
        }));
        assert_eq!(executor.shared.live.load(Ordering::SeqCst), 1);
    }

    #[test]
    /// Queued behind a busy worker, a job could start after its caller stopped waiting.
    fn a_job_no_worker_is_free_for_is_refused_not_queued() {
        let executor = ParallelExecutor::new(Duration::from_secs(1));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let running = Arc::new(AtomicUsize::new(0));
        let (job_gate, job_running) = (gate.clone(), running.clone());
        assert!(executor.try_submit(Box::new(move || {
            job_running.fetch_add(1, Ordering::SeqCst);
            let (open, opened) = &*job_gate;
            let open = open.lock().unwrap_or_else(|error| error.into_inner());
            let _ = opened.wait_timeout_while(open, Duration::from_secs(5), |open| !*open);
        })));
        assert!(wait_until(Duration::from_secs(1), || {
            running.load(Ordering::SeqCst) == 1
        }));

        let refused = !executor.try_submit_in(Box::new(|| {}), || None);
        let queued = executor.shared.queue.lock().unwrap().jobs.len();
        *gate.0.lock().unwrap() = true;
        gate.1.notify_all();
        assert!(refused, "빈 워커도 자리도 없는데 작업을 받았습니다");
        assert_eq!(queued, 0, "받지 못한 작업이 대기열에 남았습니다");
    }
}
