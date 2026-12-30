use super::*;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Whether `waiter` ends within a time no working wait comes near.
fn ends<T>(waiter: &std::thread::JoinHandle<T>) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !waiter.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    waiter.is_finished()
}

fn waiter(lock: &Arc<ConfigWriteLock>, stop: &Arc<AtomicBool>) -> std::thread::JoinHandle<bool> {
    let (lock, stop) = (lock.clone(), stop.clone());
    std::thread::spawn(move || lock.lock_unless(&stop).is_some())
}

#[test]
/// A thread that stops Raft while holding the lock waits for the apply thread, which waits for
/// the lock.
fn a_waiter_told_to_stop_gives_the_wait_up() {
    let lock = Arc::new(ConfigWriteLock::new());
    let stop = Arc::new(AtomicBool::new(false));
    let held = lock.lock();
    let waiter = waiter(&lock, &stop);
    std::thread::sleep(Duration::from_millis(20));
    stop.store(true, Ordering::Release);
    lock.wake();
    let gave_up = ends(&waiter);
    drop(held);

    assert!(gave_up, "멈추라고 한 뒤에도 잠금을 기다렸습니다");
    assert!(!waiter.join().unwrap(), "쥐고 있던 잠금을 함께 잡았습니다");
    assert!(
        lock.lock_unless(&stop).is_some(),
        "비어 있는 잠금은 멈추라고 한 뒤에도 잡아야 합니다"
    );
}

#[test]
fn a_waiter_not_told_to_stop_waits_for_the_lock() {
    let lock = Arc::new(ConfigWriteLock::new());
    let stop = Arc::new(AtomicBool::new(false));
    let held = lock.lock();
    let waiter = waiter(&lock, &stop);
    std::thread::sleep(Duration::from_millis(20));
    lock.wake();
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        !waiter.is_finished(),
        "멈추라는 말 없이 기다림을 포기했습니다"
    );

    drop(held);
    assert!(
        ends(&waiter),
        "풀린 잠금을 기다리던 쪽이 깨어나지 않았습니다"
    );
    assert!(waiter.join().unwrap());
}
