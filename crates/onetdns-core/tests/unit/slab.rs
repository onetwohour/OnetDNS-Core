use super::*;

#[test]
fn a_value_keeps_its_number_until_it_goes() {
    let mut slab = Slab::default();
    assert!(slab.is_empty());
    let insert = |slab: &mut Slab<char>, value| {
        let vacant = slab.vacant();
        assert_eq!(slab.insert(value), vacant);
        vacant
    };
    let [a, b, c] = ['a', 'b', 'c'].map(|value| insert(&mut slab, value));
    assert_eq!(slab.len(), 3);

    assert_eq!(slab.remove(b), Some('b'));
    assert!(slab.remove(b).is_none() && slab.get_mut(b).is_none());
    assert_eq!(slab.len(), 2);

    let [d, e] = ['d', 'e'].map(|value| insert(&mut slab, value));
    assert_eq!(d, b, "비운 번호를 다시 쓰지 않았습니다");
    let held = [a, c, d, e].map(|slot| slab.get_mut(slot).copied());
    assert_eq!(held, [Some('a'), Some('c'), Some('d'), Some('e')]);

    for slot in [a, c, d, e] {
        assert!(slab.remove(slot).is_some());
    }
    assert!(slab.is_empty());
}

#[test]
fn a_number_never_given_holds_nothing() {
    let mut slab = Slab::default();
    assert!(slab.get_mut(0).is_none() && slab.remove(0).is_none());
    slab.insert(());
    assert!(slab.get_mut(1).is_none() && slab.remove(1).is_none());
    assert!(slab.len() == 1 && !slab.is_empty());
}
