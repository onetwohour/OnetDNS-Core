use super::*;

/// What each connection here opens with.
const OPENING: usize = 1000;

#[test]
fn leases_share_one_limit_and_release_exactly_once() {
    let budget = Arc::new(Budget::new(OPENING * 2 + 10));
    let first = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
    let second = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
    assert!(
        QuicMemoryLease::try_new(budget.clone(), OPENING).is_none(),
        "세 번째 연결은 남은 자리에도, 나눈 몫에도 들지 않습니다"
    );
    assert!(first.refresh(OPENING + 10));
    assert_eq!(budget.used(), budget.limit());
    assert!(
        !first.refresh(OPENING + 11),
        "몫을 넘어 자라려면 남은 자리가 있어야 합니다"
    );
    assert!(!first.refresh(usize::MAX));
    assert_eq!(budget.used(), budget.limit());

    drop(first);
    assert_eq!(budget.used(), OPENING);
    drop(second);
    assert_eq!(budget.used(), 0);
}

#[test]
fn a_full_budget_closes_the_connection_above_its_share() {
    let budget = Arc::new(Budget::new(OPENING * 4));
    let large = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
    assert!(large.refresh(OPENING * 4));
    let small = QuicMemoryLease::try_new(budget.clone(), OPENING)
        .expect("찬 예산에서도 새 연결은 제 몫을 받아야 합니다");
    assert!(
        small.refresh(OPENING + 100),
        "몫 안에서 자란 것은 남아야 합니다"
    );
    assert!(budget.used() > budget.limit());
    assert!(
        !large.refresh(OPENING * 4),
        "예산을 넘긴 동안 몫보다 많이 쥔 연결은 닫혀야 합니다"
    );
    drop(large);
    assert!(small.refresh(OPENING + 100));
    assert!(budget.used() <= budget.limit());
}

#[test]
fn no_connection_opens_while_the_budget_is_overspent() {
    let budget = Arc::new(Budget::new(OPENING * 4));
    let large = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
    assert!(large.refresh(OPENING * 4));
    let _small = QuicMemoryLease::try_new(budget.clone(), OPENING).unwrap();
    assert!(budget.used() > budget.limit());
    assert!(
        QuicMemoryLease::try_new(budget.clone(), OPENING).is_none(),
        "넘친 예산에서 새 연결을 받았습니다"
    );
    drop(large);
    assert!(
        QuicMemoryLease::try_new(budget.clone(), OPENING).is_some(),
        "넘친 상태가 끝났는데 새 연결을 받지 않았습니다"
    );
}
