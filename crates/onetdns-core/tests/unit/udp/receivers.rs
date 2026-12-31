use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

const LONG: Duration = Duration::from_secs(30);

#[cfg(unix)]
fn block(signal: libc::c_int) {
    // SAFETY: `set` is initialized by sigemptyset, and the rest takes plain values.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, signal);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
    }
}

#[test]
fn a_wake_ends_every_receive_and_no_other_reader_notices() {
    let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    socket.set_read_timeout(Some(LONG)).unwrap();
    let addr = socket.local_addr().unwrap();
    let (receivers, stop) = (Receivers::default(), AtomicBool::new(false));
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                #[cfg(unix)]
                block(libc::SIGURG);
                let _receiving = receivers.enter();
                while !stop.load(Ordering::SeqCst) {
                    let _ = socket.recv_from(&mut [0; 8]);
                }
            });
        }
        let began = Instant::now();
        while receivers.count() < 4 {
            assert!(began.elapsed() < LONG, "스레드가 시작하지 않았습니다");
            std::thread::yield_now();
        }
        stop.store(true, Ordering::SeqCst);
        receivers.wake_all(addr, began + LONG).unwrap();
        assert_eq!(receivers.count(), 0);
        assert!(began.elapsed() < LONG / 2, "신호 없이 기다렸습니다");
    });
    #[cfg(unix)]
    assert!(
        !crate::poll::readable(&socket, Duration::ZERO).unwrap(),
        "함께 읽는 쪽이 받을 데이터그램을 보냈습니다"
    );
}

#[test]
fn a_wake_without_receivers_does_nothing() {
    let receivers = Receivers::default();
    drop(receivers.enter());
    receivers.wake(([127, 0, 0, 1], 9).into()).unwrap();
    let began = Instant::now();
    receivers
        .wake_all(([127, 0, 0, 1], 9).into(), began + LONG)
        .unwrap();
    assert!(began.elapsed() < LONG / 2);
}

#[test]
fn a_thread_that_does_not_leave_is_given_up_on() {
    let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let receivers = Receivers::default();
    let _receiving = receivers.enter();
    receivers
        .wake_all(
            socket.local_addr().unwrap(),
            Instant::now() + Duration::from_millis(20),
        )
        .unwrap();
    assert_eq!(receivers.count(), 1);
}
