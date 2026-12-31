use std::sync::Arc;

use super::{Leftover, FREED_PER_BYTE_STORED};
use crate::memory::{Budget, Share};

#[test]
fn claims_that_fit_in_what_is_left_are_whole() {
    let budget = Arc::new(Budget::firm(1000));
    let leftover = Leftover::of(budget.clone());
    let claims = [600, 300].map(|wanted| leftover.claim(wanted));
    let settings = Share::new(budget);
    assert!(settings.resize(0, 100));
    assert_eq!(claims[0].allowed(600), 600);
    assert_eq!(claims[1].allowed(300), 300);
    assert_eq!(
        claims[1].allowed(7),
        7,
        "일부만 쥐는 표의 몫이 달라졌습니다"
    );
}

#[test]
fn claims_share_what_is_left_in_proportion() {
    let budget = Arc::new(Budget::firm(1000));
    let leftover = Leftover::of(budget.clone());
    let (large, small) = (leftover.claim(900), leftover.claim(300));
    let settings = Share::new(budget);
    for held in [0, 400, 999, 1000] {
        let before = settings.held();
        assert!(settings.resize(before, held));
        let left = 1000 - held;
        assert_eq!(large.allowed(900), left * 3 / 4);
        assert_eq!(small.allowed(300), left / 4);
        let parts: usize = (0..9).map(|_| large.allowed(100)).sum();
        assert!(parts <= left * 3 / 4, "나눠 쥔 표들이 몫을 넘었습니다");
    }
}

#[test]
fn a_dropped_claim_leaves_its_part_to_the_others() {
    let leftover = Leftover::of(Arc::new(Budget::firm(100)));
    let kept = leftover.claim(100);
    let gone = leftover.claim(300);
    assert_eq!(kept.allowed(100), 25);
    drop(gone);
    assert_eq!(kept.allowed(100), 100);
}

#[test]
fn claims_larger_than_any_memory_still_share() {
    let leftover = Leftover::of(Arc::new(Budget::firm(usize::MAX / 2)));
    let claims = [0, 1].map(|_| leftover.claim(usize::MAX / 2));
    for claim in &claims {
        assert_eq!(claim.allowed(usize::MAX / 2), usize::MAX / 4);
    }
}

#[test]
fn a_cache_gives_back_many_times_what_it_takes_in() {
    let budget = Arc::new(Budget::firm(1000));
    let claim = Leftover::of(budget.clone()).claim(1000);
    let settings = Share::new(budget);
    assert_eq!(claim.room(1000, 990, 5), 1000);
    assert!(settings.resize(0, 900));
    assert_eq!(claim.room(1000, 990, 5), 990 - 5 * FREED_PER_BYTE_STORED);
    assert_eq!(claim.room(1000, 110, 5), 100);
    assert_eq!(claim.room(1000, 990, usize::MAX), 100);
}
