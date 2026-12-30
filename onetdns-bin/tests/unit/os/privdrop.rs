use super::*;

#[test]
/// The check fails before dropping, so the test process keeps its privileges. Run as root, it
/// picks a non-zero user and group, since 0 is rejected before threads are counted.
fn refuses_to_drop_while_other_threads_run() {
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let other = std::thread::spawn(move || {
        let _ = stopped.recv();
    });
    let uid = match unsafe { libc::getuid() } {
        0 => 65534,
        uid => uid,
    };
    let gid = match unsafe { libc::getgid() } {
        0 => 65534,
        gid => gid,
    };
    let result = drop_privileges(&uid.to_string(), Some(&gid.to_string()));
    stop.send(()).expect("스레드에 멈추라고 알림");
    other.join().expect("스레드 종료");
    let error = result.expect_err("다른 스레드가 도는데 권한을 내려놓았다");
    assert!(
        error.contains("threads are running"),
        "스레드와 무관한 이유로 실패했다: {error}"
    );
}
