use super::*;
use std::time::Duration;

#[test]
fn a_shutdown_signal_ends_a_wait_for_the_installed_stop() {
    // Without the handler, which would take over this process's signals.
    let installed = INSTALLED.get_or_init(Arc::default);
    let waiter = std::thread::spawn(|| installed.sleep(Duration::from_secs(3600)));
    std::thread::sleep(Duration::from_millis(50));
    // SAFETY: errno_slot returns this thread's errno.
    unsafe { errno_slot().write(libc::EDOM) };
    handle_shutdown_signal(libc::SIGTERM);
    let errno = std::io::Error::last_os_error().raw_os_error();
    assert_eq!(errno, Some(libc::EDOM));
    onetdns_core::test_time::wait_until(
        "종료 시그널이 기다리는 쪽을 깨우지 않았습니다",
        || waiter.is_finished(),
    );
    assert!(waiter.join().unwrap());
}
