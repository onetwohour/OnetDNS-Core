use super::*;

#[test]
fn an_answer_is_claimed_once_a_second_from_its_time_on() {
    let marks = Marks::new(90, true);
    assert!(!marks.claim(89), "아직 다시 물을 때가 아닙니다");
    assert!(marks.claim(90));
    assert!(!marks.claim(90), "같은 초에 두 번 다시 묻습니다");
    assert!(marks.claim(91));
    assert!(marks.stale_ok());
}

#[test]
fn failures_in_a_row_put_the_next_try_off_twice_as_long() {
    let marks = Marks::new(100, true);
    let mut age = 100;
    let waits = [1, 2, 4, 8, 16, 32, 64, 128, 256];
    for wait in waits.into_iter().chain([300; 10]) {
        marks.back_off(age);
        assert_eq!(marks.due(), age + wait);
        age = marks.due();
    }
    assert!(marks.stale_ok());
}

#[test]
fn a_try_put_off_is_not_a_failure() {
    let marks = Marks::new(10, false);
    marks.put_off(10);
    assert_eq!(marks.due(), 11);
    marks.back_off(11);
    assert_eq!(marks.due(), 12);
    assert!(!marks.stale_ok());
}

#[test]
fn use_is_taken_once_and_changes_nothing_else() {
    let marks = Marks::new(10, true);
    marks.back_off(10);
    assert!(!marks.take_used());
    marks.mark_used();
    marks.back_off(11);
    assert!(marks.take_used());
    assert!(!marks.take_used());
    assert_eq!((marks.due(), marks.stale_ok()), (13, true));
}

#[test]
fn an_age_too_long_to_write_down_leaves_the_other_marks() {
    let marks = Marks::new(u32::MAX, false);
    assert_eq!((marks.due(), marks.stale_ok()), (DUE_AGE_SECS, false));
    marks.back_off(u32::MAX);
    marks.put_off(u32::MAX);
    assert_eq!((marks.due(), marks.stale_ok()), (DUE_AGE_SECS, false));
    assert!(!marks.take_used());
    marks.back_off(5);
    assert_eq!(marks.due(), 7);
}

#[test]
fn the_same_answer_stored_anew_is_asked_for_again_when_it_would_have_been() {
    let marks = Marks::new(90, true).at_age(30, 70);
    assert_eq!((marks.due(), marks.stale_ok()), (60, true));
    assert_eq!(Marks::new(90, true).at_age(30, 20).due(), 20);
    assert_eq!(Marks::new(90, true).at_age(95, 5).due(), 0);

    let failing = Marks::new(90, true);
    failing.back_off(90);
    failing.back_off(91);
    let marks = failing.at_age(91, 1);
    assert_eq!(
        marks.due(),
        2,
        "이어진 실패로 미룬 때를 새 수명으로 당겼습니다"
    );
    marks.back_off(2);
    assert_eq!(marks.due(), 6, "이어진 실패의 횟수를 잃었습니다");
}
