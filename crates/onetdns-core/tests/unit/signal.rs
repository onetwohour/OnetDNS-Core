use std::sync::Arc;
use std::time::Instant;

use super::*;

const LONG: Duration = Duration::from_secs(60);

#[test]
fn a_signal_ends_the_waits_before_and_after_it_is_raised() {
    let waits: [fn(&Signal) -> bool; 3] = [
        |signal| signal.sleep(LONG),
        |signal| {
            wait_any(&[&Signal::default(), signal]);
            signal.is_raised()
        },
        |signal| any_ready([(signal.socket().unwrap(), Interest::Read)], LONG).unwrap(),
    ];
    let started = Instant::now();
    let signal = Arc::new(Signal::default());
    let waiting = waits.map(|wait| {
        let signal = signal.clone();
        std::thread::spawn(move || wait(&signal))
    });
    std::thread::sleep(Duration::from_millis(100));
    assert!(
        waiting.iter().all(|waiting| !waiting.is_finished()),
        "신호가 없는데 깨어났습니다"
    );
    signal.raise();
    for waiting in waiting {
        assert!(waiting.join().unwrap());
    }
    let raised_first = Signal::default();
    raised_first.raise();
    for wait in waits {
        assert!(wait(&signal));
        assert!(wait(&raised_first));
    }
    assert!(started.elapsed() < LONG, "신호에 깨어나지 않았습니다");
}

#[test]
fn a_wait_for_a_socket_ends_when_it_or_the_signal_is_ready() {
    let signal = Signal::default();
    let quiet = Waker::new().unwrap();
    let loud = Waker::new().unwrap();
    loud.wake();
    let started = Instant::now();
    signal.wait_readable(loud.socket(), LONG);
    let time = Duration::from_millis(100);
    signal.wait_readable(quiet.socket(), time);
    assert!(started.elapsed() >= time / 2, "기다리지 않았습니다");
    signal.raise();
    signal.wait_readable(quiet.socket(), LONG);
    assert!(started.elapsed() < LONG);
}

#[test]
fn a_sleep_without_a_signal_lasts_its_time() {
    let time = Duration::from_millis(100);
    let started = Uptime::now();
    assert!(!sleep(time, &[&Signal::default(), &Signal::default()]));
    assert!(started.elapsed() >= time);
}

#[test]
fn a_signal_raised_as_a_thread_starts_to_wait_is_not_lost() {
    for _ in 0..200 {
        let signal = Signal::default();
        std::thread::scope(|scope| {
            scope.spawn(|| signal.raise());
            assert!(signal.sleep(LONG), "신호를 놓쳤습니다");
        });
    }
}
