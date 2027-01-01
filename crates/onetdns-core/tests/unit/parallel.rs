use super::*;
use std::collections::HashSet;
use std::sync::{Condvar, Mutex};
use std::time::Instant;

use crate::test_time::WAIT;

#[test]
fn results_keep_the_order_of_the_items() {
    for count in [0, 1, 7, 1_000] {
        let doubled = map(count, 1, |at| at * 2);
        assert_eq!(doubled, (0..count).map(|at| at * 2).collect::<Vec<_>>());
    }
    let taken_in_turns = map(16, 1, |at| {
        thread::sleep(std::time::Duration::from_millis(1));
        at
    });
    assert_eq!(taken_in_turns, (0..16).collect::<Vec<_>>());
}

#[test]
fn a_thread_starts_only_with_enough_to_do() {
    let threads_for = |count, wanted| {
        let (seen, joined) = (Mutex::new(HashSet::new()), Condvar::new());
        let limit = Instant::now() + WAIT;
        map(count, 8, |_| {
            let mut seen = seen.lock().unwrap();
            if seen.insert(thread::current().id()) {
                joined.notify_all();
            }
            let left = limit.saturating_duration_since(Instant::now());
            drop(joined.wait_timeout_while(seen, left, |seen| seen.len() < wanted));
        });
        seen.into_inner().unwrap().len()
    };
    assert_eq!(threads_for(15, 1), 1);
    assert!(threads_for(16, 1) <= 2);
    let wanted = cores().min(3);
    let threads = threads_for(400, wanted);
    assert!(
        (wanted..=cores()).contains(&threads),
        "코어가 {}개인데 스레드 {threads}개가 일했습니다",
        cores()
    );
}

#[test]
fn a_panic_reaches_the_caller() {
    let failed = std::panic::catch_unwind(|| {
        map(64, 1, |at| assert_ne!(at, 63));
    });
    assert!(failed.is_err());
}
