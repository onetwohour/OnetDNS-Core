use super::*;
use std::time::Duration;

impl EventCount {
    pub(crate) fn listeners(&self) -> usize {
        self.listeners.load(Ordering::Relaxed)
    }
}

#[test]
fn an_event_between_waits_ends_the_next_one_for_every_thread() {
    let events = EventCount::default();
    let far = Instant::now() + Duration::from_secs(60);
    let (mut first, mut second) = (0, 0);
    events.advance();
    events.wait(&mut first, far);
    events.wait(&mut second, far);
    assert_eq!((first, second), (1, 1));

    std::thread::scope(|scope| {
        for mut seen in [first, second] {
            let events = &events;
            scope.spawn(move || {
                events.wait(&mut seen, far);
                assert_eq!(seen, 2);
            });
        }
        std::thread::sleep(Duration::from_millis(20));
        events.advance();
    });
    assert!(Instant::now() < far, "울림을 듣지 못했습니다");
}

#[test]
fn a_wait_without_events_ends_at_its_time() {
    let events = EventCount::default();
    let mut seen = 0;
    let by = Instant::now() + Duration::from_millis(20);
    events.wait(&mut seen, by);
    assert!(Instant::now() >= by);
    assert_eq!(seen, 0);
}
