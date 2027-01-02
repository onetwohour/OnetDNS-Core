use super::*;

use crate::test_time::WAIT;

#[test]
fn a_signal_ends_a_wait_without_an_error() {
    let waiter = std::thread::spawn(|| {
        let started = Instant::now();
        let mut ready = Vec::new();
        let poller = Poller::new().unwrap();
        poller.wait(&mut ready, Some(WAIT)).unwrap();
        assert_eq!(ready, []);
        started.elapsed()
    });
    crate::test_sockets::interrupt(&waiter, WAIT);
    assert!(waiter.join().unwrap() < WAIT);
}
