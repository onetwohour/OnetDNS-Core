use super::*;
use std::time::Duration;

#[test]
fn slots_come_due_in_the_order_of_their_times() {
    let start = Instant::now();
    let at = |millis| start + Duration::from_millis(millis);
    let mut timers = Timers::default();
    for (slot, millis) in [(2, 30), (0, 10), (5, 20), (1, 10)] {
        timers.arm(slot, at(millis));
    }
    assert_eq!(timers.next_due(), Some(at(10)));
    assert_eq!(timers.due(at(9)), None);
    let due: Vec<_> = std::iter::from_fn(|| timers.due(at(20))).collect();
    assert_eq!(due, [0, 1, 5]);
    assert_eq!(timers.next_due(), Some(at(30)));
}

#[test]
fn a_slot_keeps_one_wake_up_the_earliest_asked_for() {
    let start = Instant::now();
    let at = |millis| start + Duration::from_millis(millis);
    let mut timers = Timers::default();
    timers.arm(3, at(20));
    timers.arm(3, at(30));
    assert_eq!(timers.next_due(), Some(at(20)));
    timers.arm(3, at(10));
    assert_eq!(timers.next_due(), Some(at(10)));

    assert_eq!(timers.due(at(40)), Some(3));
    assert_eq!(timers.due(at(40)), None, "슬롯 하나를 두 번 깨웠습니다");
    timers.arm(3, at(50));
    assert_eq!(timers.due(at(50)), Some(3));
}
