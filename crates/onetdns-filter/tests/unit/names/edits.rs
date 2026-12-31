use std::collections::BTreeMap;

use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::{kept, peak};

use super::*;
use crate::engine::testing::branching_names;
use Edit::{Add, Remove};

fn edits(changes: &[(Edit, &str)]) -> NameEdits {
    let mut edits = NameEdits::default();
    for (edit, name) in changes {
        edits.push(*edit, name);
    }
    edits
}

fn listed(edits: NameEdits) -> BTreeMap<String, u32> {
    let map = edits.build(usize::MAX).unwrap();
    map.entries().collect()
}

fn names(names: &[(&str, u32)]) -> BTreeMap<String, u32> {
    let names = names
        .iter()
        .map(|(name, source)| (name.to_string(), *source));
    names.collect()
}

#[test]
fn changes_take_effect_in_the_order_they_were_made() {
    for (changes, expected) in [
        (&[][..], &[][..]),
        (&[(Add(1), "a"), (Add(2), "a")], &[("a", 1)]),
        (&[(Add(1), "a"), (Remove, "a"), (Add(2), "a")], &[("a", 2)]),
        (&[(Add(1), "a"), (Add(1), "b"), (Remove, "a")], &[("b", 1)]),
        (&[(Remove, "a"), (Add(3), "a"), (Add(1), "a")], &[("a", 3)]),
        (&[(Remove, "a")], &[]),
        (
            &[(Add(1), "a"), (Add(1), "a"), (Add(1), "")],
            &[("", 1), ("a", 1)],
        ),
    ] {
        assert_eq!(listed(edits(changes)), names(expected), "{changes:?}");
        for cut in 0..=changes.len() {
            let (first, later) = changes.split_at(cut);
            let mut joined = edits(first);
            joined.append(edits(later));
            assert_eq!(listed(joined), names(expected), "{changes:?} {cut}");
        }
    }
}

#[test]
fn many_changes_leave_what_a_map_of_them_would() {
    let mut rng = Rng::new(97);
    let mut known = BTreeMap::new();
    let mut edits = NameEdits::default();
    for _ in 0..200 {
        let edit = match rng.below(3) {
            0 => Remove,
            _ => Add(rng.below(4) as u32),
        };
        for _ in 0..rng.below(80) {
            let name = format!("n{}.t{}.test", rng.below(500), rng.below(3));
            edits.push(edit, &name);
            match edit {
                Add(source) => {
                    known.entry(name).or_insert(source);
                }
                Remove => {
                    known.remove(&name);
                }
            }
        }
    }
    assert_eq!(listed(edits), known);
}

fn numbered(count: usize) -> impl Iterator<Item = String> {
    (0..count).map(move |n| format!("name{}.example.com", n * 7919 % count))
}

#[test]
fn a_name_longer_than_any_query_is_left_out() {
    let (longest, longer) = ("a".repeat(KEY_MAX), "a".repeat(KEY_MAX + 1));
    let edits = edits(&[(Add(1), &longest), (Add(1), &longer)]);
    assert_eq!(listed(edits), names(&[(&longest, 1)]));
}

#[test]
fn edits_count_what_they_hold() {
    let numbered: Vec<String> = numbered(5000).collect();
    let make = || {
        let mut edits = NameEdits::default();
        numbered.iter().for_each(|name| edits.push(Add(1), name));
        edits
    };
    assert_eq!(make().held(), kept(make));
    let closed = || {
        let mut edits = NameEdits::default();
        edits.append(make());
        edits
    };
    assert_eq!(closed().held(), kept(closed));
}

#[test]
fn a_map_and_the_unread_names_share_the_room() {
    let lists = |count: usize| {
        let mut all = NameEdits::default();
        for _ in 0..count {
            let mut list = NameEdits::default();
            branching_names(1 << 16).for_each(|name| list.push(Add(1), &name));
            all.append(list);
        }
        all
    };
    let map = lists(1).build(usize::MAX).unwrap().storage_bytes();
    let unread = lists(1).held();
    assert!(unread < map && 2 * map < 8 * unread, "{unread}, {map}");

    let edits = lists(1);
    let refused = peak(|| assert!(edits.build(unread).is_none()));
    assert!(refused < (map - unread) / 2, "{refused}, {map}");

    assert!(lists(8).build(2 * map).is_none());
    assert!(lists(8).build(8 * unread + map).is_some());
}

#[test]
fn a_map_is_built_only_in_the_room_it_has() {
    let make = || {
        let mut edits = NameEdits::default();
        numbered(60_000).for_each(|name| edits.push(Add(1), &name));
        NameEdits::of_runs(edits.into_runs(), Add(1))
    };
    let map = make().build(usize::MAX).unwrap().storage_bytes();
    let runs = make().held();
    let enough = map + runs / 2;
    let fits = |room| make().build(room).is_some();
    assert!(fits(enough) && !fits(map - 1) && !fits(0));

    let peak_within = |room| peak(|| make().build(room)) - peak(make);
    assert!(peak_within(enough) < 2 * map);
    assert!(peak_within(0) < map / 8);

    let one = || edits(&[(Add(1), "name.example")]);
    let whole = one().build(usize::MAX).unwrap().storage_bytes();
    assert!(one().build(whole).is_some() && one().build(whole - 1).is_none());
}
