use std::collections::{BinaryHeap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use crate::memory::{queue_entry_bytes, queue_room};
use crate::places::{Place, Places};

/// std's default.
pub const STACK_BYTES: usize = 2 << 20;

/// Shorter starts threads for every burst, longer keeps a burst's stacks after it.
pub const IDLE: Duration = Duration::from_secs(30);

static RUNNING: Places = Places::new();

/// Its stack and the three messages it keeps between jobs, doubled past the longest.
const HELD_BYTES: usize = STACK_BYTES + 3 * 2 * MAX_DNS_WIRE_LEN;

pub fn limit() -> usize {
    let paid = crate::memory::Holder::ExtraWorkers.bytes() / HELD_BYTES;
    paid.min(crate::upstream::left())
}

#[must_use]
pub struct Extra {
    _place: Place<'static>,
}

impl Extra {
    pub fn try_new() -> Option<Self> {
        RUNNING.take(limit()).map(|place| Self { _place: place })
    }
}

pub trait Work: Send + Sync + 'static {
    type Job: Send + 'static;
    type Local;

    fn local(&self) -> Self::Local;

    fn run(&self, local: &mut Self::Local, job: Self::Job);
}

pub struct Closures;

impl Work for Closures {
    type Job = Box<dyn FnOnce() + Send>;
    type Local = ();

    fn local(&self) {}

    fn run(&self, (): &mut (), job: Self::Job) {
        job();
    }
}

#[derive(Debug)]
pub enum Refused<T> {
    Full(T),
    Unserved(T),
}

impl<T> Refused<T> {
    pub fn into_inner(self) -> T {
        match self {
            Self::Full(value) | Self::Unserved(value) => value,
        }
    }

    fn map<U>(self, f: impl FnOnce(T) -> U) -> Refused<U> {
        match self {
            Self::Full(value) => Refused::Full(f(value)),
            Self::Unserved(value) => Refused::Unserved(f(value)),
        }
    }
}

#[derive(Default)]
pub struct Flow {
    next: u64,
}

pub const fn waiting_bytes<J>() -> usize {
    queue_entry_bytes::<Waiting<J>>()
}

enum Jobs<J> {
    Arrival(VecDeque<(J, usize)>),
    Turns(Turns<J>),
}

struct Turns<J> {
    waiting: BinaryHeap<Waiting<J>>,
    /// A flow with nothing waiting starts here, so idling earns no turns.
    now: u64,
    /// Orders the jobs of one turn.
    arrivals: u64,
}

struct Waiting<J> {
    turn: u64,
    arrival: u64,
    job: J,
    bytes: usize,
}

impl<J> Waiting<J> {
    fn place(&self) -> (u64, u64) {
        (self.turn, self.arrival)
    }
}

/// Reversed, so the heap's greatest is the job to take first.
impl<J> Ord for Waiting<J> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other.place().cmp(&self.place())
    }
}

impl<J> PartialOrd for Waiting<J> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<J> PartialEq for Waiting<J> {
    fn eq(&self, other: &Self) -> bool {
        self.place() == other.place()
    }
}

impl<J> Eq for Waiting<J> {}

impl<J> Jobs<J> {
    fn turns() -> Self {
        Jobs::Turns(Turns {
            waiting: BinaryHeap::new(),
            now: 0,
            arrivals: 0,
        })
    }

    fn len(&self) -> usize {
        match self {
            Jobs::Arrival(jobs) => jobs.len(),
            Jobs::Turns(turns) => turns.waiting.len(),
        }
    }

    fn push(&mut self, flow: Option<&mut Flow>, job: J, bytes: usize) {
        let turns = match self {
            Jobs::Arrival(jobs) => return jobs.push_back((job, bytes)),
            Jobs::Turns(turns) => turns,
        };
        let turn = flow.map_or(turns.now, |flow| {
            let turn = flow.next.max(turns.now);
            flow.next = turn + 1;
            turn
        });
        turns.waiting.push(Waiting {
            turn,
            arrival: turns.arrivals,
            job,
            bytes,
        });
        turns.arrivals += 1;
    }

    fn pop(&mut self) -> Option<(J, usize)> {
        match self {
            Jobs::Arrival(jobs) => {
                let job = jobs.pop_front();
                if let Some(room) = queue_room(jobs.len(), jobs.capacity()) {
                    jobs.shrink_to(room);
                }
                job
            }
            Jobs::Turns(turns) => {
                let waiting = turns.waiting.pop()?;
                if let Some(room) = queue_room(turns.waiting.len(), turns.waiting.capacity()) {
                    turns.waiting.shrink_to(room);
                }
                turns.now = waiting.turn;
                Some((waiting.job, waiting.bytes))
            }
        }
    }

    fn take(&mut self) -> Self {
        match self {
            Jobs::Arrival(jobs) => Jobs::Arrival(std::mem::take(jobs)),
            Jobs::Turns(turns) => Jobs::Turns(Turns {
                waiting: std::mem::take(&mut turns.waiting),
                now: turns.now,
                arrivals: turns.arrivals,
            }),
        }
    }
}

/// A job waits behind busy threads only while what waits fits the capacity.
pub struct Pool<W: Work> {
    work: W,
    name: &'static str,
    capacity: usize,
    idle_for: Duration,
    place: fn() -> Option<Extra>,
    state: Mutex<State<W::Job>>,
    ready: Condvar,
    left: Condvar,
}

struct State<J> {
    jobs: Jobs<J>,
    bytes: usize,
    threads: usize,
    idle: usize,
    started: Vec<JoinHandle<()>>,
    closed: bool,
}

impl<W: Work> Pool<W> {
    pub fn new(name: &'static str, work: W, capacity: usize) -> Arc<Self> {
        Self::taking(name, work, capacity, IDLE, Extra::try_new)
    }

    pub fn taking_turns(name: &'static str, work: W, capacity: usize) -> Arc<Self> {
        Self::build(name, work, capacity, IDLE, Extra::try_new, Jobs::turns())
    }

    /// Served only by threads that lend themselves, so the jobs that wait can be counted.
    #[cfg(any(test, feature = "test-workers"))]
    pub fn without_extras(name: &'static str, work: W, capacity: usize) -> Arc<Self> {
        Self::taking(name, work, capacity, IDLE, || None)
    }

    fn taking(
        name: &'static str,
        work: W,
        capacity: usize,
        idle_for: Duration,
        place: fn() -> Option<Extra>,
    ) -> Arc<Self> {
        let jobs = Jobs::Arrival(VecDeque::new());
        Self::build(name, work, capacity, idle_for, place, jobs)
    }

    fn build(
        name: &'static str,
        work: W,
        capacity: usize,
        idle_for: Duration,
        place: fn() -> Option<Extra>,
        jobs: Jobs<W::Job>,
    ) -> Arc<Self> {
        Arc::new(Self {
            work,
            name,
            capacity,
            idle_for,
            place,
            state: Mutex::new(State {
                jobs,
                bytes: 0,
                threads: 0,
                idle: 0,
                started: Vec::new(),
                closed: false,
            }),
            ready: Condvar::new(),
            left: Condvar::new(),
        })
    }

    pub fn work(&self) -> &W {
        &self.work
    }

    pub fn start(self: &Arc<Self>, count: usize) -> std::io::Result<()> {
        let mut state = self.lock();
        for _ in 0..count {
            self.spawn(&mut state, None, None)?;
        }
        Ok(())
    }

    /// `make` runs only once the pool takes the job.
    pub fn submit_with<F>(self: &Arc<Self>, bytes: usize, make: F) -> Result<(), Refused<F>>
    where
        F: FnOnce() -> W::Job,
    {
        self.submit_as(None, bytes, make)
    }

    pub fn submit_in_turn<F>(
        self: &Arc<Self>,
        flow: &mut Flow,
        bytes: usize,
        make: F,
    ) -> Result<(), Refused<F>>
    where
        F: FnOnce() -> W::Job,
    {
        self.submit_as(Some(flow), bytes, make)
    }

    fn submit_as<F>(
        self: &Arc<Self>,
        flow: Option<&mut Flow>,
        bytes: usize,
        make: F,
    ) -> Result<(), Refused<F>>
    where
        F: FnOnce() -> W::Job,
    {
        let mut state = self.lock();
        if state.closed {
            return Err(Refused::Full(make));
        }
        if state.idle <= state.jobs.len() {
            let started = (self.place)().is_some_and(|extra| {
                self.spawn(&mut state, Some(self.idle_for), Some(extra))
                    .is_ok()
            });
            if !started && state.threads == 0 {
                return Err(Refused::Unserved(make));
            }
            if !started && state.bytes.saturating_add(bytes) > self.capacity {
                return Err(Refused::Full(make));
            }
        }
        state.bytes += bytes;
        state.jobs.push(flow, make(), bytes);
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    pub fn hold_with<F>(&self, bytes: usize, make: F) -> Result<(), Refused<F>>
    where
        F: FnOnce() -> W::Job,
    {
        let mut state = self.lock();
        if state.closed || state.bytes.saturating_add(bytes) > self.capacity {
            return Err(Refused::Full(make));
        }
        state.bytes += bytes;
        state.jobs.push(None, make(), bytes);
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    pub fn submit(self: &Arc<Self>, job: W::Job) -> Result<(), Refused<W::Job>> {
        self.submit_with(std::mem::size_of::<W::Job>(), || job)
            .map_err(|refused| refused.map(|job| job()))
    }

    /// Asks `stay` only when it wakes without a job, so whoever changes it calls `wake`.
    pub fn serve(&self, local: &mut W::Local, stay: impl Fn() -> bool) {
        let mut state = self.lock();
        state.threads += 1;
        state.idle += 1;
        drop(state);
        self.serve_jobs(local, None, stay);
    }

    pub fn wake(&self) {
        // Under the lock, so a lent thread between asking and waiting does not miss it.
        drop(self.lock());
        self.ready.notify_all();
    }

    /// Returns how many ended outside a request boundary.
    pub fn close(&self, deadline: Option<Instant>) -> usize {
        let mut state = self.lock();
        state.closed = true;
        self.ready.notify_all();
        if let Some(deadline) = deadline {
            while state.threads > 0 {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                state = self
                    .left
                    .wait_timeout(state, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        }
        let all_left = deadline.is_none() || state.threads == 0;
        let started = std::mem::take(&mut state.started);
        drop(state);
        started
            .into_iter()
            .filter(|thread| all_left || thread.is_finished())
            .map(JoinHandle::join)
            .filter(Result::is_err)
            .count()
    }

    pub fn abandon(&self, deadline: Option<Instant>) -> usize {
        let waiting = {
            let mut state = self.lock();
            state.closed = true;
            state.bytes = 0;
            state.jobs.take()
        };
        drop(waiting);
        self.close(deadline)
    }

    /// With `state` held, the thread counts as idle before it can look for work.
    fn spawn(
        self: &Arc<Self>,
        state: &mut State<W::Job>,
        rest: Option<Duration>,
        extra: Option<Extra>,
    ) -> std::io::Result<()> {
        let pool = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name(self.name.into())
            .stack_size(STACK_BYTES)
            .spawn(move || {
                let mut local = pool.work.local();
                pool.serve_jobs(&mut local, rest, || true);
                drop(extra);
            });
        match spawned {
            Ok(thread) => {
                state.started.retain(|thread| !thread.is_finished());
                state.started.push(thread);
                state.threads += 1;
                state.idle += 1;
                Ok(())
            }
            Err(error) => {
                // Only at powers of two, so running out of threads does not flood the log.
                static FAILURES: AtomicU64 = AtomicU64::new(0);
                let count = FAILURES.fetch_add(1, Ordering::Relaxed) + 1;
                if count.is_power_of_two() {
                    crate::warn!(
                        event = "workers.start_failed",
                        pool = self.name,
                        count,
                        %error,
                        "Could not start a worker thread"
                    );
                }
                Err(error)
            }
        }
    }

    fn serve_jobs(&self, local: &mut W::Local, rest: Option<Duration>, stay: impl Fn() -> bool) {
        let mut state = self.lock();
        loop {
            let leave_at = rest.map(|rest| Instant::now() + rest);
            let job = loop {
                if let Some(job) = state.jobs.pop() {
                    break Some(job);
                }
                if state.closed || !stay() {
                    break None;
                }
                state = match leave_at {
                    None => self
                        .ready
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner),
                    Some(at) => {
                        let left = at.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            break None;
                        }
                        self.ready
                            .wait_timeout(state, left)
                            .unwrap_or_else(PoisonError::into_inner)
                            .0
                    }
                };
            };
            state.idle -= 1;
            let Some((job, bytes)) = job else {
                state.threads -= 1;
                drop(state);
                self.left.notify_all();
                return;
            };
            state.bytes -= bytes;
            drop(state);
            let _ = crate::isolation::catch_request(|| self.work.run(local, job));
            state = self.lock();
            state.idle += 1;
        }
    }

    fn lock(&self) -> MutexGuard<'_, State<W::Job>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
#[path = "../tests/unit/workers.rs"]
mod tests;
