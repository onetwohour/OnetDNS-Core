//! Threads that resolve what waits on upstreams. A pool belongs to one owner, such as the reader of
//! a socket or a listener, so owners share no lock. Outsiders decide how many queries wait, so the
//! process bounds together the threads that pools start when all of theirs are busy.

use std::collections::{BinaryHeap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::memory::{queue_entry_bytes, queue_room};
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

/// What the threads of a pool do with its jobs.
pub trait Work: Send + Sync + 'static {
    type Job: Send + 'static;
    /// What a thread keeps from one job to the next.
    type Local;

    fn local(&self) -> Self::Local;

    fn run(&self, local: &mut Self::Local, job: Self::Job);
}

/// Work whose jobs are closures.
pub struct Closures;

impl Work for Closures {
    type Job = Box<dyn FnOnce() + Send>;
    type Local = ();

    fn local(&self) {}

    fn run(&self, (): &mut (), job: Self::Job) {
        job();
    }
}

/// What a pool gives back when it does not take a job.
#[derive(Debug)]
pub enum Refused<T> {
    /// Every thread is busy and what waits leaves no room for the job, or the pool has closed.
    Full(T),
    /// No thread serves the pool and none can start.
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

/// One source of jobs, such as a connection, in a pool from [`Pool::taking_turns`]. Flows with jobs
/// waiting take one job each in turn.
#[derive(Default)]
pub struct Flow {
    /// The turn its next job takes, unless the pool has moved past it.
    next: u64,
}

/// What a job of type `J` makes a pool hold while it waits, besides what the job points to.
pub const fn waiting_bytes<J>() -> usize {
    queue_entry_bytes::<Waiting<J>>()
}

/// The jobs waiting for a thread, each with the bytes it was counted as.
enum Jobs<J> {
    /// Taken in the order they came.
    Arrival(VecDeque<(J, usize)>),
    /// Taken by turn, and in the order they came within a turn.
    Turns(Turns<J>),
}

struct Turns<J> {
    waiting: BinaryHeap<Waiting<J>>,
    /// The turn of the job taken last. A flow with nothing waiting starts there, so time without
    /// jobs earns it no turns ahead of the others.
    now: u64,
    /// Jobs pushed so far, which orders the jobs of one turn.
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

    /// A job without a flow takes the current turn. Jobs that go in the order they came ignore
    /// `flow`.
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

    /// Gives back the room a backlog left ([`queue_room`]).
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

    #[cfg(test)]
    fn capacity(&self) -> usize {
        match self {
            Jobs::Arrival(jobs) => jobs.capacity(),
            Jobs::Turns(turns) => turns.waiting.capacity(),
        }
    }

    /// Every waiting job, leaving none.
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

/// The threads serving one owner: base threads it starts, threads its owner lends, and extra
/// threads that start in free `Extra` places while none is idle and leave after `IDLE` without
/// work. A job waits behind busy threads only while what waits fits in the pool's capacity.
pub struct Pool<W: Work> {
    work: W,
    name: &'static str,
    /// Bytes of jobs that may wait while every thread is busy.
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
    /// Threads waiting for a job, and ones still starting.
    idle: usize,
    /// Threads the pool started that may still run, joined when it closes.
    started: Vec<JoinHandle<()>>,
    closed: bool,
}

impl<W: Work> Pool<W> {
    /// No threads until the first job. Jobs are taken in the order they came.
    pub fn new(name: &'static str, work: W, capacity: usize) -> Arc<Self> {
        Self::taking(name, work, capacity, IDLE, Extra::try_new)
    }

    /// `new`, for jobs of several flows that take turns ([`Pool::submit_in_turn`]), so a flow
    /// with many jobs waiting does not hold up the others.
    pub fn taking_turns(name: &'static str, work: W, capacity: usize) -> Arc<Self> {
        Self::build(name, work, capacity, IDLE, Extra::try_new, Jobs::turns())
    }

    /// Served only by threads that lend themselves, so the jobs that wait can be counted.
    #[cfg(any(test, feature = "test-workers"))]
    pub fn without_extras(name: &'static str, work: W, capacity: usize) -> Arc<Self> {
        Self::taking(name, work, capacity, IDLE, || None)
    }

    /// Extra threads take their places from `place` and leave after `idle_for` without work.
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

    /// Starts `count` base threads, which stay until the pool closes. On an error the ones started
    /// before it stay as well.
    pub fn start(self: &Arc<Self>, count: usize) -> std::io::Result<()> {
        let mut state = self.lock();
        for _ in 0..count {
            self.spawn(&mut state, None, None)?;
        }
        Ok(())
    }

    /// Hands a job to an idle thread, or to a new one in a free `Extra` place; with neither, the
    /// job waits behind the busy threads if `bytes` more fit. `make` builds the job only once the
    /// pool takes it, so a refused job is never built.
    pub fn submit_with<F>(self: &Arc<Self>, bytes: usize, make: F) -> Result<(), Refused<F>>
    where
        F: FnOnce() -> W::Job,
    {
        self.submit_as(None, bytes, make)
    }

    /// `submit_with` for a job of `flow`, in a pool from [`Pool::taking_turns`].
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

    /// Queues a job `submit_with` gave back as unserved, for its owner to run by lending a thread
    /// with [`Pool::serve`]. Refused as full when `bytes` more do not fit or the pool has closed.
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

    /// `submit_with` for a job already built, counted as its inline size.
    pub fn submit(self: &Arc<Self>, job: W::Job) -> Result<(), Refused<W::Job>> {
        self.submit_with(std::mem::size_of::<W::Job>(), || job)
            .map_err(|refused| refused.map(|job| job()))
    }

    /// Lends the calling thread to the pool until `stay` turns false while no job waits, or the
    /// pool closes. Asks `stay` only when it wakes without a job, so whoever changes the answer
    /// calls `wake`.
    pub fn serve(&self, local: &mut W::Local, stay: impl Fn() -> bool) {
        let mut state = self.lock();
        state.threads += 1;
        state.idle += 1;
        drop(state);
        self.serve_jobs(local, None, stay);
    }

    /// Wakes the threads waiting for a job, so a lent one asks its owner again whether to stay.
    pub fn wake(&self) {
        // Under the lock, so a lent thread between asking and waiting does not miss it.
        drop(self.lock());
        self.ready.notify_all();
    }

    /// Takes no more jobs; the threads finish what waits and leave. Joins the threads the pool
    /// started, or with a `deadline` only those that have left by then, and returns how many of
    /// them ended outside a request boundary. Threads lent to the pool are their owner's to join.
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

    /// `close`, except that the jobs still waiting are dropped rather than run: for an owner that
    /// can no longer use what they would produce.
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

    /// Starts a thread that serves until the pool closes, or until `rest` passes without a job.
    /// The caller holds `state`, so the thread counts as idle before it can look for work.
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
                // Only every power-of-two failure, so running out of threads does not flood the
                // log.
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

    /// Takes jobs until the pool closes with none waiting, until `rest` passes without a job, or
    /// until `stay` turns false; it never leaves a job waiting. `stay` is asked whenever the thread
    /// wakes without a job. The thread counts among the pool's threads and idle ones until it
    /// returns. A job's panic ends only that job.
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
mod tests;
