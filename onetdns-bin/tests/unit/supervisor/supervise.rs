use super::*;

use onetdns_core::test_scratch::ScratchDir;

use crate::link::wire::Writer;
use crate::update::trial::testing::on_trial;

const LONG: Duration = Duration::from_secs(30);

/// Lists no test, so it exits at once.
const EXITS: [&str; 3] = ["--list", "--exact", "no test has this name"];
const WAITS: [&str; 3] = [
    "--ignored",
    "--exact",
    "update::install::tests::waits_while_a_test_swaps_its_executable",
];

fn worker(args: &[&str]) -> (Worker, Stream, Option<std::process::ChildStdin>) {
    let (ours, theirs) = wire::pair().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let stdin = child.stdin.take();
    (Worker::new(Process::from(child), ours), theirs, stdin)
}

fn introduced(protocol: u32) -> (Worker, Stream) {
    let (worker, theirs, _) = worker(&EXITS);
    let mut hello = Frame::new(channel::HELLO);
    let mut out = Writer(&mut hello.payload);
    out.u32(protocol);
    out.bytes(b"9.9.9");
    wire::send(&theirs, &hello).unwrap();
    (worker, theirs)
}

fn stop_after(time: Duration) -> Arc<Signal> {
    let stop = Arc::<Signal>::default();
    let raised = stop.clone();
    std::thread::spawn(move || {
        std::thread::sleep(time);
        raised.raise();
    });
    stop
}

fn supervisor() -> Supervisor {
    Supervisor {
        config_path: None,
        no_web: true,
        stop: stop_after(LONG),
        program: PathBuf::new(),
        console: None,
        ready: None,
        trial: None,
        unreverted: None,
        policy: RestartPolicy::default(),
        restarts: 0,
        #[cfg(target_os = "linux")]
        run_as: None,
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        behind: false,
    }
}

/// Until it runs, a child that another test starts holds a copy of the descriptor.
fn close(theirs: Stream) {
    #[cfg(unix)]
    theirs.shutdown(std::net::Shutdown::Both).unwrap();
    drop(theirs);
}

fn heard(theirs: &Stream) -> Option<u8> {
    match wire::recv(theirs, Instant::now() + Duration::from_secs(5), &[]) {
        Ok(frame) => Some(frame.kind),
        Err(LinkError::Gone) => None,
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn a_worker_of_another_protocol_supersedes_the_supervisor() {
    let (child, theirs) = introduced(PROTOCOL + 1);
    assert!(matches!(
        supervisor().watch(child, &mut || {}).unwrap(),
        Watched::Superseded
    ));
    assert_eq!(
        heard(&theirs),
        None,
        "다른 규약의 작업 프로세스에는 답하지 않습니다"
    );
}

#[test]
fn a_successor_of_another_protocol_is_refused() {
    let (current, told) = introduced(PROTOCOL);
    let (worker, theirs) = introduced(PROTOCOL + 1);
    let mut successor = Successor {
        worker,
        trial: None,
    };
    let failure = successor.step(&current, &mut None).expect("거절");
    assert!(matches!(&failure, Failure::Refused(reason) if reason.contains("protocol")));
    assert!(successor.give_up(Some(&current), failure).is_none());
    assert_eq!(heard(&theirs), None, "후속 프로세스를 잇지 않습니다");
    assert_eq!(heard(&told), Some(channel::NO_SUCCESSOR));
}

#[test]
fn a_ready_from_a_successor_that_is_gone_does_not_end_the_running_version() {
    let (current, told) = introduced(PROTOCOL);
    let (worker, theirs, stdin) = worker(&WAITS);
    wire::send(&theirs, &Frame::new(channel::READY)).unwrap();
    close(theirs);
    let mut successor = Successor {
        worker: Worker {
            answered: true,
            ..worker
        },
        trial: None,
    };
    let mut ending = None;
    assert!(successor.step(&current, &mut ending).is_none());
    assert!(ending.is_none(), "채널을 닫은 뒤의 준비는 믿지 않습니다");
    drop(stdin);
    let deadline = Instant::now() + LONG;
    let failure = loop {
        if let Some(failure) = successor.step(&current, &mut ending) {
            break failure;
        }
        assert!(Instant::now() < deadline, "끝난 것을 알아채지 못했습니다");
        successor.worker.process.await_exit(LONG);
    };
    assert!(matches!(&failure, Failure::Exited(_)));
    assert!(successor.give_up(None, failure).is_none());
    drop(current);
    assert_eq!(
        heard(&told),
        None,
        "실행 중인 버전에 끝내라고 하지 않습니다"
    );
}

#[test]
fn the_start_is_reported_until_a_worker_is_ready() {
    let mut supervisor = Supervisor {
        ready: Some(Box::new(|| {})),
        ..supervisor()
    };
    let stop = supervisor.stop.clone();
    let (child, _theirs, mut stdin) = worker(&WAITS);
    let mut reports = 0;
    let watched = supervisor.watch(child, &mut || {
        reports += 1;
        stdin.take();
        stop.raise();
    });
    assert!(matches!(watched.unwrap(), Watched::Stopped));
    assert_eq!(
        reports, 1,
        "준비 전의 작업 프로세스를 기다리는 동안 알립니다"
    );
}

#[test]
fn a_wait_lasts_until_the_nearest_deadline() {
    let scratch = ScratchDir::new();
    let trial = on_trial(&scratch);
    let expires = trial.deadline();
    let mut supervisor = Supervisor {
        ready: Some(Box::new(|| {})),
        trial: Some(trial),
        ..supervisor()
    };
    assert_eq!(supervisor.due(None, None, None), Some(expires));
    let trial = supervisor.trial.take().unwrap();
    supervisor.unreverted = Some((trial, String::new()));
    assert_eq!(supervisor.due(None, None, None), Some(expires));
    let (trial, _) = supervisor.unreverted.take().unwrap();

    let (worker, _theirs, _) = worker(&EXITS);
    let mut successor = Successor {
        worker,
        trial: Some(trial),
    };
    let hello = successor.worker.started + HELLO_WAIT;
    assert_eq!(supervisor.due(Some(&successor), None, None), Some(hello));
    successor.worker.answered = true;
    assert_eq!(supervisor.due(Some(&successor), None, None), Some(expires));

    let mut ending = Ending {
        deadline: Instant::now(),
        killed: false,
    };
    assert_eq!(
        supervisor.due(Some(&successor), Some(&ending), None),
        Some(ending.deadline)
    );
    ending.killed = true;
    let reported = Instant::now();
    assert_eq!(
        supervisor.due(Some(&successor), Some(&ending), Some(reported)),
        Some(reported + WAIT_REPORT_INTERVAL)
    );
    supervisor.ready = None;
    successor.trial = None;
    assert_eq!(
        supervisor.due(Some(&successor), Some(&ending), Some(reported)),
        None
    );
}

#[test]
fn a_wait_ends_at_its_deadline() {
    let (child, _theirs, _stdin) = worker(&WAITS);
    let supervisor = supervisor();
    let ending = Ending {
        deadline: Instant::now() + Duration::from_millis(50),
        killed: false,
    };
    supervisor.wait(&child, None, Some(&ending), None);
    let stopped = supervisor.stop.is_raised();
    assert!(!stopped, "기한이 지난 뒤에도 기다렸습니다");
}

#[test]
fn a_worker_is_seen_to_end_after_its_channel_closed() {
    let (mut child, _theirs, stdin) = worker(&WAITS);
    child.open = false;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(stdin);
    });
    let began = Instant::now();
    while child.process.try_wait().unwrap().is_none() {
        wait_for_any(&Signal::default(), &[&child], LONG);
    }
    assert!(began.elapsed() < LONG);
}

#[cfg(unix)]
#[test]
fn a_worker_told_to_stop_may_finish() {
    use std::io::Read;

    let script = "trap 'sleep 0.2; echo finished; exit' TERM; echo started; \
                  for i in $(seq 600); do sleep 0.05; done";
    let mut child = std::process::Command::new("sh")
        .args(["-c", script])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = child.stdout.take().unwrap();
    said.read_exact(&mut [0; "started\n".len()]).unwrap();
    let (ours, _theirs) = wire::pair().unwrap();
    terminate_child(&Worker::new(Process::from(child), ours), None);
    let mut rest = String::new();
    said.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "finished\n");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_supervisor_behind_its_worker_gives_way_before_starting_another() {
    let mut supervisor = Supervisor {
        behind: true,
        ..supervisor()
    };
    let (worker, theirs, _) = worker(&EXITS);
    close(theirs);
    let adopted = Worker {
        answered: true,
        ready: true,
        ..worker
    };
    assert!(matches!(
        supervisor.run(Some(adopted), &mut || {}).unwrap(),
        Ended::Superseded
    ));
}
