use super::*;
use std::net::IpAddr;

#[test]
fn permits_then_throttles() {
    let tb: TokenBucket<IpAddr> = TokenBucket::new(1, 2).unwrap();
    let ip: IpAddr = "1.2.3.4".parse().unwrap();
    assert!(tb.check(&ip));
    assert!(tb.check(&ip));
    assert!(!tb.check(&ip));

    assert!(tb.check(&"5.6.7.8".parse().unwrap()));
}

#[test]
fn disabled_when_zero() {
    assert!(TokenBucket::<IpAddr>::new(0, 0).is_none());
}

#[test]
fn survives_poisoned_shard() {
    let tb: TokenBucket<IpAddr> = TokenBucket::new(5, 5).unwrap();
    let ip: IpAddr = "9.9.9.9".parse().unwrap();
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _g = tb.buckets.lock(&ip);
        panic!("intentional poison");
    }));
    assert!(poisoned.is_err(), "패닉이 뮤텍스를 poison");

    assert!(tb.check(&ip), "poison 이후에도 정상 허용");
}

#[test]
fn unique_keys_remain_bounded() {
    let capacity = 1000;
    let tb: TokenBucket<u32> = TokenBucket::with_capacity(1, 1, capacity).unwrap();
    for key in 0..100_000u32 {
        assert!(tb.check(&key), "처음 보는 키는 토큰이 남아 있어야 합니다");
    }
    let kept: usize = tb.buckets.each().map(|map| map.len()).sum();
    assert!(kept <= capacity, "키 {kept}개가 남았습니다");
}

#[test]
fn two_full_limiters_fill_their_share_and_no_more() {
    let tb: TokenBucket<IpAddr> = TokenBucket::new(1, 1).unwrap();
    let entry = BoundedMap::<IpAddr, Bucket>::ENTRY_BYTES;
    let held = 2 * entry * tb.buckets.each().map(|map| map.cap()).sum::<usize>();
    let share = Holder::RateLimitBuckets.bytes();
    assert!(
        held <= share,
        "두 제한기가 몫을 넘었습니다: {held} > {share}"
    );
    assert!(
        held + 2 * entry >= share,
        "두 제한기가 몫을 다 쓰지 않습니다: {held} / {share}"
    );
}

#[test]
fn a_new_key_spends_its_first_token_on_insert() {
    let tb: TokenBucket<u32> = TokenBucket::new(1, 3).unwrap();
    assert!(tb.check(&7) && tb.check(&7) && tb.check(&7));
    assert!(!tb.check(&7), "burst 3 이면 네 번째는 막아야 합니다");
}

#[test]
fn a_refund_gives_back_one_token_up_to_the_burst() {
    let tb: TokenBucket<u32> = TokenBucket::new(1, 2).unwrap();
    assert!(tb.check(&7) && tb.check(&7));
    assert!(!tb.check(&7));
    tb.refund(&7);
    assert!(tb.check(&7), "돌려받은 토큰으로 한 번 더 허용해야 합니다");
    assert!(!tb.check(&7), "돌려받은 토큰은 하나뿐이어야 합니다");

    tb.refund(&7);
    tb.refund(&7);
    tb.refund(&7);
    assert!(tb.check(&7) && tb.check(&7));
    assert!(!tb.check(&7), "돌려받아도 burst 를 넘지 않아야 합니다");

    tb.refund(&8);
    assert_eq!(
        tb.buckets.each().map(|map| map.len()).sum::<usize>(),
        1,
        "검사한 적 없는 키는 돌려받을 토큰이 없어 버킷을 만들지 않아야 합니다"
    );
}
