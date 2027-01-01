use super::*;
use std::thread::ScopedJoinHandle;
use std::time::{Duration, Instant};

use onetdns_core::test_threads::spawn;

fn ends<T>(waiter: &ScopedJoinHandle<'_, T>) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !waiter.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    waiter.is_finished()
}

#[test]
fn a_waiter_told_to_stop_gives_the_wait_up() {
    let lock = ConfigWriteLock::new();
    let stop = Signal::default();
    std::thread::scope(|scope| {
        let held = lock.lock();
        let mut waiter = spawn(scope, || lock.lock_unless(&stop).is_some());
        assert!(waiter.sleeps(), "쥐고 있는 잠금을 기다리지 않았습니다");
        stop.raise();
        lock.wake();
        let gave_up = ends(&waiter.thread);
        drop(held);

        assert!(gave_up, "멈추라고 한 뒤에도 잠금을 기다렸습니다");
        assert!(
            !waiter.thread.join().unwrap(),
            "쥐고 있던 잠금을 함께 잡았습니다"
        );
    });
    assert!(
        lock.lock_unless(&stop).is_some(),
        "비어 있는 잠금은 멈추라고 한 뒤에도 잡아야 합니다"
    );
}

#[test]
fn a_waiter_not_told_to_stop_waits_for_the_lock() {
    let lock = ConfigWriteLock::new();
    let stop = Signal::default();
    std::thread::scope(|scope| {
        let held = lock.lock();
        let mut waiter = spawn(scope, || lock.lock_unless(&stop).is_some());
        assert!(waiter.sleeps(), "쥐고 있는 잠금을 기다리지 않았습니다");
        lock.wake();
        let waited_on = waiter.sleeps();
        drop(held);
        let woken = ends(&waiter.thread);
        stop.raise();
        lock.wake();
        assert!(waited_on, "멈추라는 말 없이 기다림을 포기했습니다");
        assert!(woken, "풀린 잠금을 기다리던 쪽이 깨어나지 않았습니다");
        assert!(waiter.thread.join().unwrap());
    });
}
