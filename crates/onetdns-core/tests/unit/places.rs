use super::*;

#[test]
fn places_run_out_at_the_limit_and_come_back_when_dropped() {
    let places = Places::new();
    let first = places.take(2).expect("빈 자리를 받지 못했습니다");
    let _second = places.take(2).expect("두 번째 자리를 받지 못했습니다");
    assert!(places.take(2).is_none(), "한도를 넘겨 자리를 내줬습니다");
    assert_eq!(places.left(2), 0);

    drop(first);
    assert_eq!(places.left(2), 1);
    assert!(
        places.take(2).is_some(),
        "돌려준 자리를 다시 쓰지 못했습니다"
    );
}
