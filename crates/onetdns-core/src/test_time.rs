use std::time::{Duration, Instant};

use crate::Uptime;

pub fn ago(age: Duration) -> Uptime {
    let then = Uptime::now().checked_sub(age);
    then.unwrap_or_else(|| panic!("this machine has not been up for {age:?}"))
}

pub const WAIT: Duration = Duration::from_secs(30);

pub fn wait_until(failure: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < deadline, "{failure}");
        std::thread::sleep(Duration::from_millis(1));
    }
}
