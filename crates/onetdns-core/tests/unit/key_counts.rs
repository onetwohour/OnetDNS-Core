use super::KeyCounts;

#[test]
fn a_key_is_held_until_its_last_count_goes() {
    let counts = KeyCounts::new(64);
    assert!(!counts.may_hold(b"a"));
    counts.add(b"a");
    counts.add(b"a");
    counts.remove(b"a");
    assert!(
        counts.may_hold(b"a"),
        "한 번 더 들어간 키가 남아 있어야 합니다"
    );
    counts.remove(b"a");
    assert!(!counts.may_hold(b"a"));
    assert_eq!(counts.total(), 0);
}
