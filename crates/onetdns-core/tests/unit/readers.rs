use super::*;
use crate::test_threads::spawn;

#[test]
fn wait_returns_only_after_a_read_in_progress_ends() {
    let readers = Readers::new();
    std::thread::scope(|scope| {
        let reading = readers.enter();
        let mut waiter = spawn(scope, || readers.wait());
        assert!(
            waiter.sleeps(),
            "진행 중인 읽기가 끝나기 전에 wait 가 돌아왔습니다"
        );
        drop(reading);
    });
}
