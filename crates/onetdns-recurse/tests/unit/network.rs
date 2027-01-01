use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use onetdns_core::log::{set_level, set_sink, Level};

use super::*;

fn fail(family: &Family, times: usize, now: Instant) {
    for _ in 0..times {
        family.unanswered(now);
    }
}

#[test]
fn a_silent_family_is_tried_by_one_query_after_each_back_off() {
    let family = Family::new("IPv6");
    let mut now = family.since + Duration::from_millis(999);
    fail(&family, 2, now);
    assert_eq!((family.is_down(), family.claim(now)), (false, true));
    fail(&family, 1, now);
    for period in (0..9).map(|doublings| 1 << doublings).chain([300; 256]) {
        let end = now + Duration::from_secs(period);
        let before = end - Duration::from_millis(1);
        assert_eq!(
            (family.is_down(), family.claim(before)),
            (true, false),
            "{period}초가 지나기 전에 물었습니다"
        );
        fail(&family, 1, before);
        assert_eq!(
            [family.claim(end), family.claim(end)],
            [true, false],
            "{period}초가 지났을 때"
        );
        fail(&family, 1, end);
        now = end;
    }
}

#[test]
fn one_answer_brings_a_silent_family_back() {
    let family = Family::new("IPv6");
    let now = Instant::now();
    fail(&family, 3, now);
    family.answered();
    fail(&family, 2, now);
    assert_eq!((family.is_down(), family.claim(now)), (false, true));
    fail(&family, 1, now);
    assert_eq!((family.is_down(), family.claim(now)), (true, false));
}

#[test]
fn queries_that_come_at_once_try_a_silent_family_once() {
    const QUERIES: usize = 8;
    let family = Family::new("IPv4");
    let mut now = Instant::now();
    fail(&family, 3, now);
    for _ in 0..100 {
        now += BACKOFF_MAX;
        let barrier = Barrier::new(QUERIES);
        let claimed: Vec<bool> = std::thread::scope(|scope| {
            let queries = [(); QUERIES].map(|()| {
                scope.spawn(|| {
                    barrier.wait();
                    family.claim(now)
                })
            });
            queries.map(|query| query.join().unwrap()).into()
        });
        assert_eq!(claimed.iter().filter(|claimed| **claimed).count(), 1);
    }
}

#[test]
fn only_a_long_silence_and_its_end_are_logged() {
    let logged = Arc::new(Mutex::new(Vec::new()));
    let log = logged.clone();
    set_level(Level::Info);
    set_sink(Some(Box::new(move |record| {
        if record.fields.contains("logged") {
            log.lock().unwrap().push(record.event.to_string());
        }
    })));
    let family = Family::new("logged");
    let mut now = Instant::now();
    fail(&family, 3, now);
    let mut try_again = |times: usize| {
        for _ in 0..times {
            now += BACKOFF_MAX;
            assert!(family.claim(now));
        }
    };
    try_again(8);
    assert_eq!(*logged.lock().unwrap(), [""; 0]);
    try_again(3);
    assert_eq!(*logged.lock().unwrap(), ["recurse.family_unanswered"]);
    family.answered();
    fail(&family, 3, now);
    family.answered();
    set_sink(None);
    assert_eq!(
        *logged.lock().unwrap(),
        ["recurse.family_unanswered", "recurse.family_recovered"]
    );
}

#[test]
fn an_intercepted_family_is_down_even_when_something_answers() {
    let family = Family::new("IPv4");
    family.avoid();
    family.answered();
    assert_eq!(
        (family.is_down(), family.claim(Instant::now())),
        (true, false)
    );
}

#[test]
fn one_family_says_nothing_about_the_other() {
    let network = Network::default();
    let now = Instant::now();
    for (ip6, name) in [(false, "IPv4"), (true, "IPv6")] {
        let (family, other) = (network.family(ip6), network.family(!ip6));
        assert_eq!(family.to_string(), name);
        fail(family, 3, now);
        family.use_tcp();
        assert_eq!((family.is_down(), other.is_down()), (true, false));
        assert_eq!((family.is_tcp_only(), other.is_tcp_only()), (true, false));
        family.answered();
        assert!(family.is_tcp_only(), "답이 왔다고 다시 UDP로 묻습니다");
        family.tcp_only.store(false, Ordering::Relaxed);
    }
}
