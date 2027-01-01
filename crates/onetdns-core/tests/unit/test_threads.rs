use std::sync::{Condvar, Mutex};

use super::*;
use crate::test_time::wait_until;
use crate::MutexExt;

#[test]
fn a_thread_is_seen_to_sleep_each_time_it_does_and_not_once_it_ends() {
    let (turn, changed) = (Mutex::new(0), Condvar::new());
    std::thread::scope(|scope| {
        let mut waiter = spawn(scope, || {
            let turn = turn.lock_recover();
            drop(changed.wait_while(turn, |turn| *turn < 2).unwrap());
        });
        let slept = [1, 2].map(|next| {
            let slept = waiter.sleeps();
            *turn.lock_recover() = next;
            changed.notify_one();
            slept
        });
        assert_eq!(slept, [true; 2], "잠든 것을 보지 못했습니다");
        wait_until("스레드가 끝나지 않습니다", || {
            waiter.thread.is_finished()
        });
        assert!(!waiter.sleeps(), "끝난 스레드가 잔다고 합니다");
    });
}
