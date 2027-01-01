use super::*;
use crate::test_time::wait_until;

#[test]
fn a_waiting_thread_sleeps_and_an_ended_one_does_not() {
    let (held, release) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let mut waiter = spawn(scope, move || release.recv());
        let waited = waiter.sleeps();
        drop(held);
        assert!(waited, "기다리는 스레드가 자지 않는다고 합니다");
        wait_until("스레드가 끝나지 않습니다", || {
            waiter.thread.is_finished()
        });
        assert!(!waiter.sleeps(), "끝난 스레드가 잔다고 합니다");
    });
}

#[cfg(target_os = "linux")]
#[test]
fn each_sleep_is_seen_once_and_a_running_thread_is_not_asleep() {
    use crate::MutexExt;
    use std::sync::{Condvar, Mutex};

    let mut running = Task::current();
    std::thread::sleep(Duration::from_millis(1));
    assert!(!running.fell_asleep(), "실행 중인 스레드가 잔다고 합니다");

    let (turn, changed) = (Mutex::new(0), Condvar::new());
    std::thread::scope(|scope| {
        let mut waiter = spawn(scope, || {
            let turn = turn.lock_recover();
            drop(changed.wait_while(turn, |turn| *turn < 2).unwrap());
        });
        let looks = [1, 2].map(|next| {
            let looks = (waiter.sleeps(), waiter.task.fell_asleep());
            *turn.lock_recover() = next;
            changed.notify_one();
            looks
        });
        assert_eq!(looks, [(true, false); 2], "(새로 잠듦, 같은 잠을 다시 봄)");
    });
}
