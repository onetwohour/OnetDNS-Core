use super::*;
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[test]
fn wait_returns_only_after_a_read_in_progress_ends() {
    let readers = &Readers::new();
    // Made in the scope, so a failed check drops `release` and the read ends.
    std::thread::scope(|scope| {
        let (entered, entered_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel::<()>();
        scope.spawn(move || {
            let _reading = readers.enter();
            entered.send(()).unwrap();
            let _ = release_rx.recv();
        });
        entered_rx.recv().unwrap();
        let waiter = scope.spawn(move || readers.wait());
        // A wait that skipped the read would end well within this.
        let until = Instant::now() + Duration::from_millis(20);
        while Instant::now() < until {
            assert!(
                !waiter.is_finished(),
                "진행 중인 읽기가 끝나기 전에 wait 가 돌아오면 안 됩니다"
            );
        }
        release.send(()).unwrap();
        waiter.join().unwrap();
    });
}
