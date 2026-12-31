use std::fmt::Write;

use super::*;

const LIMIT: usize = 4096;

fn budget() -> Arc<Budget> {
    Arc::new(Budget::new(LIMIT))
}

#[test]
fn an_answer_pays_for_the_room_it_takes_until_it_is_gone() {
    let requests = budget();
    let mut writing = Writing::new(&requests);
    for piece in ["[", &"1,".repeat(500), "2]"] {
        writing.write_str(piece).unwrap();
        let kept = writing.kept.as_ref().unwrap();
        assert!(requests.used() >= kept.len(), "쓴 만큼 치르지 않았습니다");
    }
    let body = writing.finish().ok().unwrap();
    assert_eq!(body.len(), 1003);
    assert_eq!(body.unpaid(), 0);
    assert_eq!(requests.used(), body.len(), "남는 자리까지 치르고 있습니다");
    drop(body);
    assert_eq!(requests.used(), 0);
}

#[test]
fn an_answer_may_take_all_that_is_left() {
    let requests = budget();
    let mut writing = Writing::new(&requests);
    for _ in 0..LIMIT {
        writing.write_char('x').unwrap();
    }
    assert_eq!(writing.finish().ok().unwrap().len(), LIMIT);
}

#[test]
fn a_refused_answer_gives_its_memory_back_and_tells_its_length() {
    let requests = budget();
    let other = Share::new(requests.clone());
    assert!(other.resize(0, LIMIT - 100));
    let mut writing = Writing::new(&requests);
    for _ in 0..300 {
        writing.write_str("0123456789").unwrap();
    }
    assert_eq!(requests.used(), other.held());
    assert_eq!(writing.finish().err(), Some(3000));
}

#[test]
fn an_answer_over_the_whole_budget_stops_where_it_passes_it() {
    let requests = budget();
    let mut writing = Writing::new(&requests);
    let mut pieces = 0;
    while writing.write_str("0123456789").is_ok() {
        pieces += 1;
        assert!(pieces <= LIMIT, "끝없이 씁니다");
    }
    assert_eq!(pieces, LIMIT / 10);
    assert_eq!(writing.finish().err(), Some((LIMIT / 10 + 1) * 10));
    assert_eq!(requests.used(), 0);
}
