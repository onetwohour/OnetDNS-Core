use super::KeyCounts;

#[test]
fn a_key_is_held_until_its_last_count_goes() {
    let counts = KeyCounts::new(64);
    assert!(!counts.may_hold(b"a"));
    let steps: [(fn(&KeyCounts, &[u8]), u32); 4] = [
        (KeyCounts::add, 1),
        (KeyCounts::add, 2),
        (KeyCounts::remove, 1),
        (KeyCounts::remove, 0),
    ];
    for (step, held) in steps {
        step(&counts, b"a");
        assert_eq!((counts.may_hold(b"a"), counts.total()), (held > 0, held));
    }
}
