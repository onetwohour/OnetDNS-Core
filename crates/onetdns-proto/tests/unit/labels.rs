use super::*;

use std::collections::HashMap;

use crate::Name;

#[test]
fn parent_canonical_keys_reach_lowercase_names_up_to_the_root() {
    let keys: HashMap<Name, usize> = ["www.example.com", "com", ""]
        .iter()
        .enumerate()
        .map(|(at, s)| (Name::from_str(s).unwrap(), at))
        .collect();
    let mut buf = [0; MAX_NAME_LEN];
    let key = Name::from_str("WWW.Example.COM")
        .unwrap()
        .canonical_key_into(&mut buf);
    let found: Vec<Option<usize>> = std::iter::successors(key, |key| parent_canonical_key(key))
        .map(|key| keys.get(key).copied())
        .collect();
    assert_eq!(found, [Some(0), None, Some(1), Some(2)]);
    assert_eq!(parent_canonical_key(&[0]), None);
}

#[test]
fn names_compare_like_the_standard_library_does() {
    for (a, b) in (0..=u8::MAX).flat_map(|a| (0..=u8::MAX).map(move |b| (a, b))) {
        let (mut left, mut right) = ([b'a', 0xE1, 0, b'Z', b'@', b'[', a, 0x7F], [0; 8]);
        right.copy_from_slice(&left.to_ascii_uppercase());
        right[6] = b;
        assert_eq!(
            eq_ignore_case(&left, &right),
            a.eq_ignore_ascii_case(&b),
            "{a:#x} {b:#x}"
        );
        left.rotate_left(3);
        right.rotate_left(3);
        assert_eq!(eq_ignore_case(&left, &right), a.eq_ignore_ascii_case(&b));
    }
    for (a, b) in (0..40).flat_map(|a| (0..40).map(move |b| (a, b))) {
        assert_eq!(eq_ignore_case(&vec![b'a'; a], &vec![b'A'; b]), a == b);
    }
    let bytes: Vec<u8> = (0..40).map(|i| b'a' + i % 26).collect();
    for len in 0..bytes.len() {
        let name = &bytes[..len];
        assert!(eq_ignore_case(name, &name.to_ascii_uppercase()), "{len}");
        assert!(!eq_ignore_case(name, &bytes[..len + 1]), "{len}");
        assert!(!eq_ignore_case(&bytes[..len + 1], name), "{len}");
        for at in 0..len {
            let mut other = name.to_vec();
            other[at] = b'-';
            assert!(!eq_ignore_case(name, &other), "{len} {at}");
        }
    }
}

#[test]
fn two_names_share_the_longest_name_they_are_both_at_or_below() {
    for (left, right, shared) in [
        ("a.b.example", "a.b.example", "a.b.example"),
        ("x.a.b.example", "b.example", "b.example"),
        ("ab.example", "b.example", "example"),
        ("a.b.example", "a.c.example", "example"),
        ("example", "test", "."),
    ] {
        let key = |name: &str| Name::from_str(name).unwrap().canonical_key();
        let (left, right, shared) = (key(left), key(right), key(shared));
        assert_eq!(shared_suffix_len(&left, &right), shared.len());
        assert_eq!(shared_suffix_len(&right, &left), shared.len());
    }
}
