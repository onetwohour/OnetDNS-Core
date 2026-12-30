use super::*;
use crate::generation::handoff::wire::Writer;

/// Lists no test, so it exits at once.
const EXITS: [&str; 3] = ["--list", "--exact", "no test has this name"];
/// Runs until its stdin closes.
const WAITS: [&str; 3] = [
    "--ignored",
    "--exact",
    "update::install::tests::waits_while_a_test_swaps_its_executable",
];

/// A worker whose process is this test binary run with `args`, the far end of its channel, and
/// the process's stdin.
fn worker(args: &[&str]) -> (Worker, Stream, Option<std::process::ChildStdin>) {
    let (ours, theirs) = wire::pair().unwrap();
    ours.set_nonblocking(true).unwrap();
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

/// A worker that said hello with `protocol`, and the far end of its channel. Its process exits
/// at once.
fn introduced(protocol: u32) -> (Worker, Stream) {
    let (worker, theirs, _) = worker(&EXITS);
    let mut hello = Frame::new(channel::HELLO);
    let mut out = Writer(&mut hello.payload);
    out.u32(protocol);
    out.bytes(b"9.9.9");
    wire::send(&theirs, &hello).unwrap();
    (worker, theirs)
}

fn supervisor() -> Supervisor {
    Supervisor {
        config_path: None,
        no_web: true,
        stop: Arc::new(AtomicBool::new(false)),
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

/// The next thing the supervisor sent, or None once it closed its end.
fn heard(theirs: &Stream) -> Option<u8> {
    match wire::recv(theirs, Instant::now() + Duration::from_secs(5), &|| false) {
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
    let (worker, theirs, _) = worker(&EXITS);
    wire::send(&theirs, &Frame::new(channel::READY)).unwrap();
    drop(theirs);
    let mut successor = Successor {
        worker: Worker {
            answered: true,
            ..worker
        },
        trial: None,
    };
    let mut ending = None;
    let failure = successor
        .step(&current, &mut ending)
        .expect("끝난 후속 프로세스의 준비는 믿지 않습니다");
    assert!(ending.is_none());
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
    let stop = Arc::new(AtomicBool::new(false));
    std::thread::spawn({
        let stop = stop.clone();
        move || {
            std::thread::sleep(Duration::from_secs(10));
            stop.store(true, Ordering::Release);
        }
    });
    let mut supervisor = Supervisor {
        stop: stop.clone(),
        ready: Some(Box::new(|| {})),
        ..supervisor()
    };
    let (child, _theirs, mut stdin) = worker(&WAITS);
    let mut reports = 0;
    let watched = supervisor.watch(child, &mut || {
        reports += 1;
        stdin.take();
        stop.store(true, Ordering::Release);
    });
    assert!(matches!(watched.unwrap(), Watched::Stopped));
    assert_eq!(
        reports, 1,
        "준비 전의 작업 프로세스를 기다리는 동안 알립니다"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_supervisor_behind_its_worker_gives_way_before_starting_another() {
    let mut supervisor = Supervisor {
        behind: true,
        ..supervisor()
    };
    let (child, _theirs) = introduced(PROTOCOL);
    assert!(matches!(
        supervisor.run(Some(child), &mut || {}).unwrap(),
        Ended::Superseded
    ));
}
