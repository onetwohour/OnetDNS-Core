use std::sync::atomic::{AtomicBool, AtomicUsize};

use super::*;

impl<J> Jobs<J> {
    fn capacity(&self) -> usize {
        match self {
            Jobs::Arrival(jobs) => jobs.capacity(),
            Jobs::Turns(turns) => turns.waiting.capacity(),
        }
    }
}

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

fn job(f: impl FnOnce() + Send + 'static) -> Box<dyn FnOnce() + Send> {
    Box::new(f)
}

/// A job that counts itself running and then waits on `gate`.
fn blocked(gate: &Arc<Gate>, running: &Arc<AtomicUsize>) -> Box<dyn FnOnce() + Send> {
    let (gate, running) = (gate.clone(), running.clone());
    job(move || {
        running.fetch_add(1, Ordering::SeqCst);
        gate.wait();
    })
}

fn counting(count: &Arc<AtomicUsize>) -> Box<dyn FnOnce() + Send> {
    let count = count.clone();
    job(move || {
        count.fetch_add(1, Ordering::SeqCst);
    })
}

static BUSY_PLACES: Places = Places::new();

#[test]
/// Queued behind a busy thread, a job could start after whoever waits on it stopped waiting.
fn a_job_finding_every_thread_busy_gets_a_new_one_or_goes_back() {
    let pool = Pool::taking("test-busy", Closures, 0, IDLE, || {
        BUSY_PLACES
            .take(PLACES)
            .map(|place| Extra { _place: place })
    });
    let gate = Arc::new(Gate::default());
    let running = Arc::new(AtomicUsize::new(0));
    for _ in 0..PLACES {
        let ran = pool.submit(blocked(&gate, &running));
        assert!(ran.is_ok(), "빈 자리가 있는데 작업을 돌려줬습니다");
    }
    let at_once = eventually(|| running.load(Ordering::SeqCst) == PLACES);
    let handed_back = matches!(pool.submit(job(|| {})), Err(Refused::Full(_)));
    let queued = pool.lock().jobs.len();
    gate.open();
    assert!(at_once, "기다리는 작업마다 스레드가 하나씩 붙지 않았습니다");
    assert!(handed_back, "쉬는 스레드도 자리도 없는데 작업을 받았습니다");
    assert_eq!(queued, 0, "받지 않은 작업이 대기열에 남았습니다");
    assert_eq!(pool.close(None), 0);
}

static WAITING_PLACE: Places = Places::new();

#[test]
/// Behind busy threads, jobs wait as long as what waits fits in the pool's capacity.
fn jobs_wait_behind_busy_threads_while_they_fit() {
    let waiting = 2 * std::mem::size_of::<<Closures as Work>::Job>();
    let pool = Pool::taking("test-waiting", Closures, waiting, IDLE, || {
        WAITING_PLACE.take(1).map(|place| Extra { _place: place })
    });
    let gate = Arc::new(Gate::default());
    let running = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicUsize::new(0));
    assert!(pool.submit(blocked(&gate, &running)).is_ok());
    assert!(eventually(|| running.load(Ordering::SeqCst) == 1));
    for _ in 0..2 {
        assert!(
            pool.submit(counting(&done)).is_ok(),
            "자리가 남았는데 기다리게 하지 않았습니다"
        );
    }
    let full = matches!(pool.submit(counting(&done)), Err(Refused::Full(_)));
    gate.open();
    assert!(full, "넘치는 작업을 기다리게 했습니다");
    assert!(
        eventually(|| done.load(Ordering::SeqCst) == 2),
        "기다린 작업을 풀지 않았습니다"
    );
    assert_eq!(pool.close(None), 0);
}

static RESTING_PLACES: Places = Places::new();

#[test]
fn threads_leave_after_idling_and_start_again_for_new_work() {
    let pool = Pool::taking(
        "test-resting",
        Closures,
        0,
        Duration::from_millis(20),
        || {
            RESTING_PLACES
                .take(PLACES)
                .map(|place| Extra { _place: place })
        },
    );
    let done = Arc::new(AtomicUsize::new(0));
    for _ in 0..PLACES {
        assert!(pool.submit(counting(&done)).is_ok());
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

    assert!(pool.submit(counting(&done)).is_ok());
    assert!(eventually(|| done.load(Ordering::SeqCst) == PLACES + 1));
}

static LONE_PLACE: Places = Places::new();

#[test]
fn a_job_that_panics_ends_only_itself() {
    let pool = Pool::taking("test-lone", Closures, 0, IDLE, || {
        LONE_PLACE.take(1).map(|place| Extra { _place: place })
    });
    let ran_on = Arc::new(Mutex::new(Vec::new()));
    let record = ran_on.clone();
    let ran = pool.submit(job(move || {
        record.lock().unwrap().push(std::thread::current().id());
        panic!("시험용 패닉");
    }));
    assert!(ran.is_ok());
    assert!(eventually(|| {
        pool.lock().idle == 1 && ran_on.lock().unwrap().len() == 1
    }));

    let record = ran_on.clone();
    let ran = pool.submit(job(move || {
        record.lock().unwrap().push(std::thread::current().id());
    }));
    assert!(ran.is_ok());
    assert!(eventually(|| ran_on.lock().unwrap().len() == 2));
    let ran_on = ran_on.lock().unwrap();
    assert_eq!(ran_on[0], ran_on[1], "패닉한 작업이 스레드를 끝냈습니다");
}

#[test]
/// Whatever waits keeps a thread to take it, however late the thread decides to go.
fn a_lent_thread_leaves_only_while_no_job_waits() {
    let pool = Pool::taking("test-lent", Closures, usize::MAX, IDLE, || None);
    assert!(
        matches!(pool.submit(job(|| {})), Err(Refused::Unserved(_))),
        "받을 스레드가 없는데 작업을 받았습니다"
    );
    let stay = Arc::new(AtomicBool::new(true));
    let lent = std::thread::spawn({
        let (pool, stay) = (pool.clone(), stay.clone());
        move || pool.serve(&mut (), || stay.load(Ordering::SeqCst))
    });
    assert!(eventually(|| pool.lock().idle == 1));
    let gate = Arc::new(Gate::default());
    let running = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicUsize::new(0));
    assert!(pool.submit(blocked(&gate, &running)).is_ok());
    assert!(eventually(|| running.load(Ordering::SeqCst) == 1));
    assert!(pool.submit(counting(&done)).is_ok());
    stay.store(false, Ordering::SeqCst);
    gate.open();
    lent.join().unwrap();
    assert_eq!(
        done.load(Ordering::SeqCst),
        1,
        "작업이 남아 있는데 빌려준 스레드가 떠났습니다"
    );
    assert_eq!(pool.lock().threads, 0);
}

#[test]
/// A job no thread can take waits, while it fits, for the thread its owner lends.
fn a_held_job_waits_for_its_owner_to_serve_it() {
    let bytes = std::mem::size_of::<Box<dyn FnOnce() + Send>>();
    let pool = Pool::taking("test-held", Closures, bytes, IDLE, || None);
    let done = Arc::new(AtomicUsize::new(0));
    let Err(Refused::Unserved(held)) = pool.submit_with(bytes, || counting(&done)) else {
        panic!("받을 스레드가 없는데 작업을 받았습니다");
    };
    assert!(pool.hold_with(bytes, held).is_ok());
    assert!(
        matches!(
            pool.hold_with(bytes, || counting(&done)),
            Err(Refused::Full(_))
        ),
        "자리를 넘는 작업을 맡았습니다"
    );
    assert_eq!(
        done.load(Ordering::SeqCst),
        0,
        "빌려준 스레드 없이 작업이 돌았습니다"
    );
    pool.serve(&mut (), || false);
    assert_eq!(
        done.load(Ordering::SeqCst),
        1,
        "맡은 작업을 풀지 않았습니다"
    );
    assert_eq!(pool.lock().threads, 0);
    pool.close(None);
    assert!(
        matches!(
            pool.hold_with(bytes, || counting(&done)),
            Err(Refused::Full(_))
        ),
        "닫힌 풀이 작업을 맡았습니다"
    );
}

#[test]
/// A lent thread waits without a period, so only its owner's wake makes it ask again.
fn a_woken_lent_thread_asks_its_owner_again() {
    let pool = Pool::taking("test-woken", Closures, 0, IDLE, || None);
    let stay = Arc::new(AtomicBool::new(true));
    let lent = std::thread::spawn({
        let (pool, stay) = (pool.clone(), stay.clone());
        move || pool.serve(&mut (), || stay.load(Ordering::SeqCst))
    });
    assert!(eventually(|| pool.lock().idle == 1));
    stay.store(false, Ordering::SeqCst);
    pool.wake();
    assert!(
        eventually(|| lent.is_finished()),
        "깨운 스레드가 남을지 다시 묻지 않았습니다"
    );
    lent.join().unwrap();
}

#[test]
/// A base thread busy past the deadline is left to finish on its own, and still takes what waits.
fn closing_waits_until_its_deadline_and_takes_no_more_jobs() {
    let pool = Pool::taking("test-closing", Closures, usize::MAX, IDLE, || None);
    pool.start(1).unwrap();
    let gate = Arc::new(Gate::default());
    let running = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicUsize::new(0));
    assert!(pool.submit(blocked(&gate, &running)).is_ok());
    assert!(eventually(|| running.load(Ordering::SeqCst) == 1));
    assert!(pool.submit(counting(&done)).is_ok());

    let closing = Instant::now();
    assert_eq!(pool.close(Some(closing + Duration::from_millis(50))), 0);
    let waited = closing.elapsed();
    let refused = matches!(pool.submit(counting(&done)), Err(Refused::Full(_)));
    gate.open();
    assert!(
        waited < Duration::from_secs(5),
        "기한을 넘겨 기다렸습니다: {waited:?}"
    );
    assert!(refused, "닫은 풀이 작업을 받았습니다");
    assert!(
        eventually(|| done.load(Ordering::SeqCst) == 1),
        "닫기 전에 기다리던 작업을 풀지 않았습니다"
    );
    assert!(eventually(|| pool.lock().threads == 0));
}

#[test]
/// What waits is gone by the time `abandon` returns; the job already running still finishes.
fn abandoning_drops_what_waits_and_finishes_what_runs() {
    let pool = Pool::taking("test-abandoning", Closures, usize::MAX, IDLE, || None);
    pool.start(1).unwrap();
    let gate = Arc::new(Gate::default());
    let running = Arc::new(AtomicUsize::new(0));
    assert!(pool.submit(blocked(&gate, &running)).is_ok());
    assert!(eventually(|| running.load(Ordering::SeqCst) == 1));
    let done = Arc::new(AtomicUsize::new(0));
    assert!(pool.submit(counting(&done)).is_ok());

    assert_eq!(pool.abandon(Some(Instant::now())), 0);
    let dropped = Arc::strong_count(&done) == 1;
    let refused = matches!(pool.submit(counting(&done)), Err(Refused::Full(_)));
    gate.open();
    assert!(dropped, "기다리던 작업을 버리지 않았습니다");
    assert!(refused, "버린 풀이 작업을 받았습니다");
    assert!(
        eventually(|| pool.lock().threads == 0),
        "돌던 작업을 마치고 떠나지 않았습니다"
    );
    assert_eq!(done.load(Ordering::SeqCst), 0, "버린 작업을 풀었습니다");
}

#[test]
/// A backlog's room goes back as its jobs are taken, whichever order the pool takes them in, so
/// each waiting job is counted at `waiting_bytes`.
fn a_drained_backlog_gives_back_its_room() {
    let mut flow = Flow::default();
    for mut jobs in [Jobs::Arrival(VecDeque::new()), Jobs::turns()] {
        for n in 0..4_097 {
            jobs.push(Some(&mut flow), n, 0);
        }
        while jobs.pop().is_some() {
            let (len, slots) = (jobs.len(), jobs.capacity());
            assert!(
                slots <= 4 * len.max(2),
                "빠지던 대기열이 일 {len}개에 칸 {slots}개를 쥐었습니다"
            );
        }
    }
}

/// Puts a job of `flow` on the pool's one thread and keeps it there until the gate opens.
fn occupy(pool: &Arc<Pool<Closures>>, flow: &mut Flow, running: &Arc<AtomicUsize>) -> Arc<Gate> {
    let gate = Arc::new(Gate::default());
    let before = running.load(Ordering::SeqCst);
    let taken = pool.submit_in_turn(flow, 0, || blocked(&gate, running));
    assert!(taken.is_ok());
    assert!(eventually(|| running.load(Ordering::SeqCst) == before + 1));
    gate
}

#[test]
/// Flows with jobs waiting take one job each in turn. A flow that had nothing waiting starts at the
/// current turn, so the time it sent nothing earns it no turns ahead of the others.
fn flows_take_turns() {
    let jobs = Jobs::turns();
    let pool = Pool::build("test-turns", Closures, usize::MAX, IDLE, || None, jobs);
    pool.start(1).unwrap();
    let order = Arc::new(Mutex::new(Vec::new()));
    let submit = |flow: &mut Flow, name: &'static str| {
        let order = order.clone();
        let taken = pool.submit_in_turn(flow, 0, || job(move || order.lock().unwrap().push(name)));
        assert!(taken.is_ok());
    };
    let (mut a, mut b, mut c) = (Flow::default(), Flow::default(), Flow::default());
    let running = Arc::new(AtomicUsize::new(0));

    let gate = occupy(&pool, &mut a, &running);
    for name in ["a1", "a2", "a3", "a4"] {
        submit(&mut a, name);
    }
    submit(&mut b, "b1");
    submit(&mut b, "b2");
    gate.open();
    assert!(eventually(|| order.lock().unwrap().len() == 6));
    assert_eq!(
        *order.lock().unwrap(),
        ["b1", "a1", "b2", "a2", "a3", "a4"],
        "다른 흐름의 작업이 밀린 작업 뒤에서 기다렸습니다"
    );

    let gate = occupy(&pool, &mut a, &running);
    submit(&mut a, "a5");
    submit(&mut a, "a6");
    submit(&mut c, "c1");
    submit(&mut c, "c2");
    gate.open();
    assert!(eventually(|| order.lock().unwrap().len() == 10));
    assert_eq!(
        order.lock().unwrap()[6..],
        ["c1", "a5", "c2", "a6"],
        "쉬던 흐름이 다른 흐름보다 차례를 앞서 받았습니다"
    );
    assert_eq!(pool.close(None), 0);
}
