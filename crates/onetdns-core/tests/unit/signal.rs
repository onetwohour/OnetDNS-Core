use std::sync::{mpsc, Arc};
use std::time::Instant;

use super::*;
use crate::test_threads::{spawn, Watched};
use crate::test_time::WAIT;

const LONG: Duration = Duration::from_secs(60);

#[test]
fn a_signal_ends_the_waits_before_and_after_it_is_raised() {
    let waits: [fn(&Signal) -> bool; 2] = [
        |signal| signal.sleep(LONG),
        |signal| crate::poll::readable(signal.waker().unwrap(), LONG).unwrap(),
    ];
    let started = Instant::now();
    let signal = &Signal::default();
    std::thread::scope(|scope| {
        let mut waiting = waits.map(|wait| spawn(scope, move || wait(signal)));
        let slept = waiting.iter_mut().all(Watched::sleeps);
        signal.raise();
        assert!(slept, "신호가 없는데 깨어났습니다");
        for waiting in waiting {
            assert!(waiting.thread.join().unwrap());
        }
    });
    let raised_first = Signal::default();
    raised_first.raise();
    for wait in waits {
        assert!(wait(signal));
        assert!(wait(&raised_first));
    }
    assert!(started.elapsed() < LONG, "신호에 깨어나지 않았습니다");
}

#[test]
fn any_of_its_signals_ends_a_wait_without_a_limit() {
    let signals: Arc<[Signal; 2]> = Arc::default();
    let (waited, (tell, told)) = (signals.clone(), mpsc::channel());
    std::thread::spawn(move || {
        wait_any(&waited.each_ref());
        tell.send(waited[1].is_raised())
    });
    std::thread::sleep(Duration::from_millis(50));
    signals[1].raise();
    assert_eq!(told.recv_timeout(WAIT), Ok(true));
    wait_any(&signals.each_ref());
}

#[test]
fn a_wait_for_a_socket_ends_when_it_or_the_signal_is_ready() {
    let signal = Signal::default();
    let quiet = Waker::new().unwrap();
    let loud = Waker::new().unwrap();
    loud.wake();
    let started = Instant::now();
    signal.wait_readable(&loud, LONG);
    let time = Duration::from_millis(100);
    signal.wait_readable(&quiet, time);
    assert!(started.elapsed() >= time / 2, "기다리지 않았습니다");
    signal.raise();
    signal.wait_readable(&quiet, LONG);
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
