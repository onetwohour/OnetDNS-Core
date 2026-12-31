use super::*;

#[test]
fn a_read_does_not_wait_and_a_closed_peer_is_seen() {
    let (ours, theirs) = pair().unwrap();
    let mut buf = [0u8; 4];
    assert_eq!(
        ours.read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!ours.peer_closed());
    theirs.write_all(b"ab").unwrap();
    drop(theirs);
    assert!(!ours.peer_closed(), "what it sent is still unread");
    assert_eq!(ours.read(&mut buf).unwrap(), 2);
    assert!(ours.try_clone().unwrap().peer_closed());
    assert_eq!(ours.read(&mut buf).unwrap(), 0);
}

const LONG: Duration = Duration::from_secs(30);

#[test]
fn a_wait_ends_with_what_arrives_the_signal_the_handle_or_the_time() {
    use std::os::windows::io::AsHandle;

    let (ours, theirs) = pair().unwrap();
    let (stop, other) = (Signal::default(), Signal::default());
    let ended = event().unwrap();
    let handles = [ended.as_handle()];
    let began = std::time::Instant::now();

    let time = Duration::from_millis(100);
    wait_for(&[&other, &stop], &[&ours], &handles, time);
    assert!(began.elapsed() >= time / 2, "기다리지 않았습니다");

    let later = |act: &(dyn Fn() + Sync)| {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                act();
            });
            wait_for(&[&other, &stop], &[&ours], &handles, LONG);
        });
    };
    later(&|| theirs.write_all(b"ab").unwrap());
    wait(&[], &[&ours], LONG);
    let mut buf = [0u8; 4];
    assert_eq!(ours.read(&mut buf).unwrap(), 2, "기다리다 읽어 버렸습니다");
    later(&|| stop.raise());
    wait(&[&stop], &[], LONG);
    drop(theirs);
    wait(&[], &[&ours], LONG);
    assert_eq!(ours.read(&mut buf).unwrap(), 0);
    assert!(began.elapsed() < LONG, "깨어나지 않은 대기가 있습니다");
}

#[test]
fn a_wait_ends_with_a_process() {
    use std::os::windows::io::AsHandle;

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--list", "--exact", "no test has this name"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let began = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        wait_for(&[], &[], &[child.as_handle()], LONG);
    }
    assert!(began.elapsed() < LONG);
}
