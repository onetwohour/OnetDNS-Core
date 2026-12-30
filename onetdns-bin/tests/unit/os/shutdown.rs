use super::*;
use onetdns_core::test_sockets::woken;
use std::time::Duration;

#[test]
fn a_shutdown_signal_wakes_the_loop_that_ends_on_the_installed_flag() {
    // Without the handler, which would take over this process's signals.
    let installed = install().unwrap();
    let waiting = waker(Some(&installed.flag)).unwrap();
    let elsewhere = waker(Some(&AtomicBool::new(false))).unwrap();
    handle_shutdown_signal(libc::SIGTERM);
    assert!(installed.flag.load(Ordering::SeqCst));
    assert!(
        !woken(&elsewhere, Duration::ZERO),
        "a signal must not wake a loop that ends on another flag"
    );
    assert!(
        woken(&waiting, Duration::from_secs(5)),
        "a signal must wake the loop that ends on the flag it sets"
    );
}
