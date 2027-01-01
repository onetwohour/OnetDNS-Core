use super::*;

#[test]
fn a_push_wakes_the_task_that_took_the_zones_once() {
    use onetdns_core::test_sockets::woken;
    use std::time::Duration;

    let kick = NotifyKick::default();
    let waker = Arc::new(Waker::new().unwrap());
    let zone = |name: &str| Name::from_str(name).unwrap();
    kick.push(&zone("early.test"));
    assert_eq!(
        kick.take(&waker),
        HashSet::from([zone("early.test")]),
        "작업이 처음 가져가기 전에 들어온 영역을 놓쳤습니다"
    );

    kick.push(&zone("First.TEST"));
    assert!(
        woken(&waker, onetdns_core::test_time::WAIT),
        "가져간 뒤의 첫 push 는 작업을 깨워야 합니다"
    );
    kick.push(&zone("second.test"));
    kick.push(&zone("first.test"));
    assert!(
        !woken(&waker, Duration::from_millis(50)),
        "가져가기 전에 다시 들어온 push 는 작업을 또 깨우지 않아야 합니다"
    );
    assert_eq!(
        kick.take(&waker),
        HashSet::from([zone("first.test"), zone("second.test")]),
        "영역 이름은 소문자로 한 번씩 모아야 합니다"
    );
}
