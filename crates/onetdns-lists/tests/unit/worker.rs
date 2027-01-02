use super::*;
use onetdns_core::signal::RESUME_LAG;
use onetdns_core::test_time::wait_until;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const ON_REQUEST: Pace = Pace {
    settle: Duration::ZERO,
    check: Duration::from_secs(3600),
};
const EAGER: Pace = Pace {
    settle: Duration::ZERO,
    check: Duration::from_millis(5),
};

struct Worker {
    shutdown: Arc<Signal>,
    thread: std::thread::JoinHandle<()>,
}

impl Worker {
    fn spawn(
        deferred: &Arc<DeferredRebuild>,
        pace: Pace,
        rebuild: impl Fn() -> Result<(usize, usize), String> + Send + 'static,
    ) -> Self {
        Self::following(deferred, pace, || false, rebuild)
    }

    fn following(
        deferred: &Arc<DeferredRebuild>,
        pace: Pace,
        stale: impl Fn() -> bool + Send + 'static,
        rebuild: impl Fn() -> Result<(usize, usize), String> + Send + 'static,
    ) -> Self {
        let shutdown = Arc::<Signal>::default();
        let thread = {
            let (deferred, shutdown) = (deferred.clone(), shutdown.clone());
            std::thread::spawn(move || deferred.run(&rebuild, &stale, &shutdown, &pace))
        };
        Self { shutdown, thread }
    }

    fn rested(self) -> Self {
        std::thread::sleep(Duration::from_millis(100));
        self
    }

    fn stop_when(self, done: impl Fn() -> bool) {
        wait_until("작업자가 요청을 처리하지 못했습니다", done);
        self.stop();
    }

    fn stop(self) -> Duration {
        let stopping = std::time::Instant::now();
        self.shutdown.raise();
        wait_until(
            "멈추라는 신호가 작업자를 깨우지 않았습니다",
            || self.thread.is_finished(),
        );
        let stopped = stopping.elapsed();
        self.thread.join().unwrap();
        stopped
    }
}

fn counted(
    builds: &Arc<AtomicUsize>,
    result: Result<(usize, usize), String>,
) -> impl Fn() -> Result<(usize, usize), String> + Send + 'static {
    let builds = builds.clone();
    move || {
        builds.fetch_add(1, Ordering::SeqCst);
        result.clone()
    }
}

fn asked(
    times: &Arc<AtomicUsize>,
    stale: impl Fn() -> bool + Send + 'static,
) -> impl Fn() -> bool + Send + 'static {
    let times = times.clone();
    move || {
        times.fetch_add(1, Ordering::SeqCst);
        stale()
    }
}

fn pending(deferred: &DeferredRebuild) -> bool {
    deferred.status_json().contains("\"pending\":true")
}

#[test]
fn requests_made_during_a_build_merge_into_one_later_build() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    let rebuild = {
        let (deferred, builds) = (deferred.clone(), builds.clone());
        move || {
            if builds.fetch_add(1, Ordering::SeqCst) == 0 {
                for _ in 0..5 {
                    deferred.request();
                }
            }
            Ok((0, 0))
        }
    };
    deferred.request();
    Worker::spawn(&deferred, ON_REQUEST, rebuild)
        .stop_when(|| builds.load(Ordering::SeqCst) >= 2 && !pending(&deferred));
    assert_eq!(builds.load(Ordering::SeqCst), 2);
}

#[test]
fn a_failed_build_is_reported_and_the_next_success_clears_it() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    let requested_ms = onetdns_core::unix_now_ms();
    deferred.request();
    let failing = counted(&builds, Err("bad \"rule\"".to_string()));
    Worker::spawn(&deferred, ON_REQUEST, failing)
        .stop_when(|| builds.load(Ordering::SeqCst) == 1 && !pending(&deferred));
    let text = deferred.status_json();
    let status = onetdns_core::json::parse(&text).unwrap();
    let error = status.get("error").and_then(|error| error.as_str());
    assert_eq!(error, Some("bad \"rule\""));
    let failed_ms = status.get("failed_ms").and_then(|ms| ms.as_u64()).unwrap();
    assert!((requested_ms..=onetdns_core::unix_now_ms()).contains(&failed_ms));

    deferred.request();
    Worker::spawn(&deferred, ON_REQUEST, counted(&builds, Ok((0, 0))))
        .stop_when(|| builds.load(Ordering::SeqCst) == 2 && !pending(&deferred));
    assert_eq!(deferred.status_json(), "{\"pending\":false,\"error\":null}");
}

#[test]
fn a_failed_build_runs_again_without_a_request() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    let rebuild = {
        let builds = builds.clone();
        move || match builds.fetch_add(1, Ordering::SeqCst) {
            0 => Err("the list could not be read".to_string()),
            _ => Ok((0, 0)),
        }
    };
    let checks = Arc::new(AtomicUsize::new(0));
    let worker = Worker::following(&deferred, EAGER, asked(&checks, || false), rebuild);
    wait_until(
        "작업자가 일정을 다시 보지 않았습니다",
        || checks.load(Ordering::SeqCst) > 1,
    );
    assert_eq!(
        builds.load(Ordering::SeqCst),
        0,
        "대조군이 무효입니다: 요청도 오류도 없이 빌드했습니다"
    );
    deferred.request();
    worker.stop_when(|| deferred.status_json() == "{\"pending\":false,\"error\":null}");
    assert_eq!(
        builds.load(Ordering::SeqCst),
        2,
        "실패한 빌드는 요청 없이 다시 돌고, 성공하면 멈춰야 합니다"
    );
}

#[test]
fn a_filter_behind_the_schedule_is_built_once() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    let behind = Arc::new(AtomicBool::new(true));
    let rebuild = {
        let (builds, behind) = (builds.clone(), behind.clone());
        move || {
            builds.fetch_add(1, Ordering::SeqCst);
            behind.store(false, Ordering::SeqCst);
            Ok((0, 0))
        }
    };
    let stale = {
        let behind = behind.clone();
        move || behind.load(Ordering::SeqCst)
    };
    let checks = Arc::new(AtomicUsize::new(0));
    Worker::following(&deferred, EAGER, asked(&checks, stale), rebuild)
        .stop_when(|| checks.load(Ordering::SeqCst) > 2);
    assert_eq!(builds.load(Ordering::SeqCst), 1);
}

#[test]
fn an_engine_installed_by_another_build_clears_the_error() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    deferred.request();
    Worker::spawn(
        &deferred,
        ON_REQUEST,
        counted(&builds, Err("no".to_string())),
    )
    .stop_when(|| builds.load(Ordering::SeqCst) == 1 && !pending(&deferred));
    deferred.clear_failure();
    assert_eq!(deferred.status_json(), "{\"pending\":false,\"error\":null}");
}

#[test]
fn a_panicking_build_does_not_stay_pending() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    let rebuild = {
        let builds = builds.clone();
        move || -> Result<(usize, usize), String> {
            builds.fetch_add(1, Ordering::SeqCst);
            panic!("build panicked");
        }
    };
    deferred.request();
    Worker::spawn(&deferred, ON_REQUEST, rebuild)
        .stop_when(|| builds.load(Ordering::SeqCst) == 1 && !pending(&deferred));
    assert!(deferred.status_json().contains("stopped unexpectedly"));
}

#[test]
fn a_request_or_a_stop_wakes_the_idle_worker_at_once() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    let worker = Worker::spawn(&deferred, ON_REQUEST, counted(&builds, Ok((0, 0)))).rested();
    let requested = std::time::Instant::now();
    deferred.request();
    wait_until(
        "요청이 쉬던 작업자를 깨우지 않았습니다",
        || builds.load(Ordering::SeqCst) == 1 && !pending(&deferred),
    );
    let built = requested.elapsed();
    let stopped = worker.rested().stop();
    assert!(
        built.max(stopped) < RESUME_LAG / 2,
        "요청과 멈추라는 신호는 쉬던 작업자를 바로 깨워야 합니다: {built:?}, {stopped:?}"
    );
}

#[test]
fn a_stop_drops_the_request_the_worker_is_waiting_out() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    let pace = Pace {
        settle: Duration::from_secs(3600),
        ..ON_REQUEST
    };
    let worker = Worker::spawn(&deferred, pace, counted(&builds, Ok((0, 0))));
    deferred.request();
    let worker = worker.rested();
    assert!(
        pending(&deferred),
        "요청을 모으는 동안에도 반영할 변경이 남았다고 알려야 합니다"
    );
    let stopped = worker.stop();
    assert!(
        stopped < RESUME_LAG / 2,
        "더 올 요청을 기다리던 작업자도 멈추라는 신호에 바로 깨야 합니다: {stopped:?}"
    );
    assert_eq!(
        builds.load(Ordering::SeqCst),
        0,
        "멈출 때 기다리던 요청은 빌드하지 않아야 합니다"
    );
}

#[test]
fn the_worker_stops_on_shutdown_without_a_request() {
    let deferred = Arc::new(DeferredRebuild::default());
    let builds = Arc::new(AtomicUsize::new(0));
    Worker::spawn(&deferred, ON_REQUEST, counted(&builds, Ok((0, 0))))
        .rested()
        .stop();
    assert_eq!(builds.load(Ordering::SeqCst), 0);
    assert!(!pending(&deferred));
}
