//! Worker threads that ask several upstreams at once, with a cap on jobs in flight.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

type ParallelJob = Box<dyn FnOnce() + Send + 'static>;

const MAX_PARALLEL_INFLIGHT: usize = 512;
/// How long an idle parallel worker stays.
const PARALLEL_WORKER_IDLE: Duration = Duration::from_secs(30);
static PARALLEL_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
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

/// Bounded dynamic worker pool for the Parallel strategy.
struct ParallelExecutor {
    shared: Arc<ParallelExecutorShared>,
    /// Queue length limit.
    capacity: usize,
    max_workers: usize,
    idle_timeout: Duration,
}

impl ParallelExecutor {
    /// No threads until the first job.
    fn new(max_workers: usize, capacity: usize, idle_timeout: Duration) -> Self {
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
            capacity: capacity.max(1),
            max_workers: max_workers.max(1),
            idle_timeout,
        }
    }

    /// The caller must hold the queue lock.
    fn spawn_worker_locked(&self) -> bool {
        let index = self.shared.next_worker.fetch_add(1, Ordering::Relaxed);
        self.shared.live.fetch_add(1, Ordering::Relaxed);
        self.shared.idle.fetch_add(1, Ordering::Relaxed);
        let shared = self.shared.clone();
        let idle_timeout = self.idle_timeout;
        match std::thread::Builder::new()
            .name(format!("onetdns-forward-parallel-{index}"))
            .spawn(move || parallel_worker_loop(shared, idle_timeout))
        {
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

    /// Adds workers only as far as the current backlog needs.
    fn try_submit(&self, job: ParallelJob) -> bool {
        let mut queue = self
            .shared
            .queue
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if queue.jobs.len() >= self.capacity {
            return false;
        }
        if self.shared.live.load(Ordering::Relaxed) == 0 && !self.spawn_worker_locked() {
            return false;
        }
        queue.jobs.push_back(job);
        let queued = queue.jobs.len();
        let idle = self.shared.idle.load(Ordering::Relaxed);
        let room = self
            .max_workers
            .saturating_sub(self.shared.live.load(Ordering::Relaxed));
        for _ in 0..queued.saturating_sub(idle).min(room) {
            if !self.spawn_worker_locked() {
                break;
            }
        }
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

fn parallel_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(4))
        .unwrap_or(32)
        .clamp(8, 128)
}

fn parallel_executor() -> &'static ParallelExecutor {
    PARALLEL_EXECUTOR.get_or_init(|| {
        ParallelExecutor::new(
            parallel_worker_count(),
            MAX_PARALLEL_INFLIGHT,
            PARALLEL_WORKER_IDLE,
        )
    })
}

/// False when the queue is full; the caller runs the job serially.
pub(crate) fn submit_parallel_job<F>(job: F) -> bool
where
    F: FnOnce() + Send + 'static,
{
    parallel_executor().try_submit(Box::new(job))
}

/// Returns how many were granted. The global cap keeps upstream load bounded however many queries
/// run at once.
pub(crate) fn acquire_parallel_slots(want: usize) -> usize {
    let mut granted = 0;
    for _ in 0..want {
        let prev = PARALLEL_INFLIGHT.fetch_add(1, Ordering::Relaxed);
        if prev >= MAX_PARALLEL_INFLIGHT {
            PARALLEL_INFLIGHT.fetch_sub(1, Ordering::Relaxed);
            break;
        }
        granted += 1;
    }
    granted
}

pub(crate) fn release_parallel_slot() {
    PARALLEL_INFLIGHT.fetch_sub(1, Ordering::Relaxed);
}

/// Releases itself on drop.
pub(crate) struct ParallelSlot;
impl Drop for ParallelSlot {
    fn drop(&mut self) {
        release_parallel_slot();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::wait_until;

    #[test]
    fn parallel_executor_scales_on_demand_and_retires_idle_workers() {
        let executor = ParallelExecutor::new(16, 32, Duration::from_millis(20));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));

        for _ in 0..4 {
            let active = active.clone();
            let peak = peak.clone();
            let completed = completed.clone();
            let release = release.clone();
            assert!(executor.try_submit(Box::new(move || {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                active.fetch_sub(1, Ordering::SeqCst);
                completed.fetch_add(1, Ordering::SeqCst);
            })));
        }

        assert!(wait_until(Duration::from_secs(1), || {
            active.load(Ordering::SeqCst) == 4
        }));
        assert_eq!(peak.load(Ordering::SeqCst), 4);
        assert_eq!(executor.shared.live.load(Ordering::SeqCst), 4);
        release.store(true, Ordering::SeqCst);
        assert!(wait_until(Duration::from_secs(1), || {
            completed.load(Ordering::SeqCst) == 4
        }));
        assert!(wait_until(Duration::from_secs(1), || {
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
        let executor = ParallelExecutor::new(1, 4, Duration::from_secs(1));
        let completed = Arc::new(AtomicUsize::new(0));
        assert!(executor.try_submit(Box::new(|| panic!("parallel job"))));
        let job_completed = completed.clone();
        assert!(executor.try_submit(Box::new(move || {
            job_completed.fetch_add(1, Ordering::SeqCst);
        })));
        assert!(wait_until(Duration::from_secs(1), || {
            completed.load(Ordering::SeqCst) == 1
        }));
        assert!(executor.shared.live.load(Ordering::SeqCst) <= 1);
    }
}
