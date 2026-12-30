use super::*;
use onetdns_core::poll::{readable, Bell};
use std::time::Duration;

/// Stands in for `install_shutdown_handler` without taking over this process's signals.
fn installed() -> &'static Arc<AtomicBool> {
    SHUTDOWN_FLAG.get_or_init(|| Arc::new(AtomicBool::new(false)))
}

fn rung(bell: &Bell) -> bool {
    let rung = readable(bell.socket(), Duration::from_millis(200)).unwrap();
    bell.drain();
    rung
}

#[test]
fn a_shutdown_signal_rings_the_loop_waiting_on_the_installed_flag() {
    let installed = installed();
    let bell = Bell::new().unwrap();
    let other = AtomicBool::new(false);
    assert!(
        ring_on_signal(&other, bell.addr()).is_none(),
        "a loop that does not wait on the flag a signal sets must not be rung by one"
    );

    let registered = ring_on_signal(installed, bell.addr());
    assert!(registered.is_some());
    handle_shutdown_signal(libc::SIGTERM);
    assert!(installed.load(Ordering::SeqCst));
    assert!(
        rung(&bell),
        "the signal handler must ring the loop waiting on the flag it sets"
    );

    drop(registered);
    handle_shutdown_signal(libc::SIGTERM);
    assert!(!rung(&bell), "a loop done waiting must not be rung again");
}
