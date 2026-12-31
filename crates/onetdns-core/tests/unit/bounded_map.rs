use super::*;
use std::collections::HashSet;
use std::hash::Hasher;

use crate::memory::{Budget, Leftover, Share};
use crate::order::UNIT;

#[derive(Debug, PartialEq, Eq)]
struct NonCloneKey(u32);

impl Hash for NonCloneKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CollidingKey(u32);

impl Hash for CollidingKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        0u8.hash(state);
    }
}

#[test]
fn index_hasher_spreads_into_the_control_byte() {
    let mut seen = std::collections::HashSet::new();
    for value in 0..256u32 {
        seen.insert((Prehashed::default().hash_one(value) >> 57) as u8);
    }
    assert!(
        seen.len() >= 64,
        "상위 7비트가 {}가지뿐입니다. 인덱스 키 확산이 빠졌습니다",
        seen.len()
    );
}

#[test]
fn basic_get_put() {
    let mut m: BoundedMap<u32, u32> = BoundedMap::new(2);
    m.put(1, 10);
    m.put(2, 20);
    assert_eq!(m.get(&1), Some(&10));
    assert_eq!(m.get(&2), Some(&20));
    assert_eq!(m.len(), 2);
}

#[test]
fn iter_skips_freed_slots() {
    let mut m: BoundedMap<u32, u32> = BoundedMap::new(3);
    m.put(1, 10);
    m.put(2, 20);
    m.put(3, 30);
    m.pop(&2);
    m.put(4, 40);
    m.put(5, 50);
    let mut seen: Vec<_> = m.iter().map(|(k, v)| (*k, *v)).collect();
    seen.sort_unstable();
    assert_eq!(seen, [(3, 30), (4, 40), (5, 50)]);
}

#[cfg(target_pointer_width = "64")]
#[test]
fn node_links_stay_compact() {
    assert_eq!(
        size_of::<Slot<Box<[u8]>, [u8; 16]>>(),
        56,
        "노드 링크나 불변 키 헤더, 빈 자리 링크가 다시 넓어졌습니다"
    );
}

#[test]
#[should_panic(expected = "map capacity must be less than u32::MAX")]
fn rejects_capacity_that_cannot_be_indexed() {
    let _ = BoundedMap::<u8, u8>::new(u32::MAX as usize);
}

#[test]
fn owned_vec_keys_support_borrowed_slice_lookup() {
    let mut map: BoundedMap<Vec<u8>, u32> = BoundedMap::new(2);
    map.put(vec![1, 2, 3], 7);

    assert_eq!(map.get([1, 2, 3].as_slice()), Some(&7));
    assert!(map.contains_key([1, 2, 3].as_slice()));
    assert_eq!(map.pop([1, 2, 3].as_slice()), Some(7));
}

#[test]
fn hashed_lookups_share_a_hasher_and_a_wrong_hash_only_misses() {
    let hasher = RandomState::new();
    let mut first = BoundedMap::with_hasher(4, hasher.clone());
    let mut second = BoundedMap::with_hasher(4, hasher.clone());
    first.put(vec![1u8, 2], 10);
    second.put(vec![1u8, 2], 20);
    let hash = hasher.hash_one([1u8, 2].as_slice());
    assert_eq!(first.get_hashed(hash, [1u8, 2].as_slice()), Some(&10));
    assert_eq!(
        second.get_mut_hashed(hash, [1u8, 2].as_slice()),
        Some(&mut 20)
    );
    assert_eq!(
        first.get_hashed(hash ^ 1, [1u8, 2].as_slice()),
        None,
        "다른 해시로는 찾지 못할 뿐 다른 항목을 돌려주면 안 됩니다"
    );
    assert_eq!(first.len(), 1);
}

#[test]
fn pop_returns_value() {
    let mut m: BoundedMap<u32, String> = BoundedMap::new(4);
    m.put(1, "a".into());
    assert_eq!(m.pop(&1), Some("a".into()));
    assert_eq!(m.pop(&1), None);
    assert!(m.is_empty());
}

#[test]
fn update_existing() {
    let mut m: BoundedMap<u32, u32> = BoundedMap::new(2);
    m.put(1, 10);
    m.put(1, 11);
    assert_eq!(m.get(&1), Some(&11));
    assert_eq!(m.len(), 1);
}

#[test]
fn slot_reuse_after_evict() {
    let mut m: BoundedMap<u32, u32> = BoundedMap::new(2);
    for i in 0..10 {
        m.put(i, i * 10);
    }

    assert_eq!(m.len(), 2);
    assert_eq!(m.get(&9), Some(&90));
    assert_eq!(m.get(&8), Some(&80));
    assert_eq!(m.get(&0), None);
}

#[test]
fn get_mut_counts_a_use() {
    let mut m = BoundedMap::new(2);
    m.put(1, 10);
    m.put(2, 20);
    *m.get_mut(&1).unwrap() = 11;
    m.put(3, 30);
    assert_eq!(m.get(&1), Some(&11));
    assert_eq!(m.get(&2), None);
}

#[test]
fn keys_do_not_need_clone() {
    let mut map = BoundedMap::new(2);
    map.put(NonCloneKey(1), 10);
    map.put(NonCloneKey(2), 20);

    assert_eq!(map.get(&NonCloneKey(1)), Some(&10));
    assert_eq!(map.evict(), Some((NonCloneKey(2), 20)));
}

#[test]
fn hash_collisions_keep_keys_distinct_through_eviction() {
    let mut map = BoundedMap::new(3);
    map.put(CollidingKey(1), 10);
    map.put(CollidingKey(2), 20);
    map.put(CollidingKey(3), 30);
    assert_eq!(map.get(&CollidingKey(2)), Some(&20));
    assert_eq!(map.pop(&CollidingKey(1)), Some(10));
    map.put(CollidingKey(4), 40);
    map.put(CollidingKey(5), 50);

    assert_eq!(map.get(&CollidingKey(3)), None);
    assert_eq!(map.peek(&CollidingKey(2)), Some(&20));
    assert_eq!(map.peek(&CollidingKey(4)), Some(&40));
    assert_eq!(map.peek(&CollidingKey(5)), Some(&50));
    assert_eq!(map.evict(), Some((CollidingKey(4), 40)));
    assert_eq!(map.evict(), Some((CollidingKey(5), 50)));
    assert_eq!(map.evict(), Some((CollidingKey(2), 20)));
    assert_eq!(map.evict(), None);
}

#[test]
fn put_weighted_with_reports_every_entry_that_leaves() {
    let mut map = BoundedMap::weighted(16, 4_096, RandomState::new());
    let mut copy = HashSet::new();
    let mut state = 0x3c6e_f372_fe94_f82bu64;
    for step in 0..20_000u32 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let key = ((state >> 32) as u16) & 63;
        let bytes = 1 + (state >> 48) as usize % 1_024;
        copy.insert((key, step));
        map.put_weighted_with(
            key,
            step,
            bytes,
            |_, _| false,
            |gone, val| {
                copy.remove(&(gone, val));
            },
        );
        let held: HashSet<(u16, u32)> = map.iter().map(|(key, val)| (*key, *val)).collect();
        assert_eq!(copy, held, "맵을 떠난 항목을 알리지 않았습니다");
    }
}

#[test]
fn overwriting_stores_the_new_key_and_hands_back_the_old_pair() {
    #[derive(Debug)]
    struct Tagged(u32, &'static str);
    impl PartialEq for Tagged {
        fn eq(&self, other: &Self) -> bool {
            self.0 == other.0
        }
    }
    impl Eq for Tagged {}
    impl Hash for Tagged {
        fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
            self.0.hash(state);
        }
    }

    let mut map = BoundedMap::new(4);
    map.put(Tagged(1, "old"), 10u32);
    let mut gone = Vec::new();
    map.put_weighted_with(
        Tagged(1, "new"),
        11,
        1,
        |_, _| false,
        |key, val| gone.push((key.1, val)),
    );
    assert_eq!(
        gone,
        [("old", 10)],
        "덮어쓴 옛 키와 값을 함께 넘겨야 합니다"
    );
    let held: Vec<_> = map.iter().map(|(key, val)| (key.1, *val)).collect();
    assert_eq!(held, [("new", 11)], "새 키를 저장해야 합니다");
}

#[test]
fn put_weighted_with_counts_the_callers_uses() {
    let mut map = BoundedMap::new(2);
    map.put(1u32, 1u32);
    map.put(2, 2);
    let mut gone = Vec::new();
    map.put_weighted_with(3, 3, 1, |key, _| *key == 1, |key, _| gone.push(key));
    assert_eq!(
        gone,
        [2],
        "쓰인 항목 대신 쓰이지 않은 항목을 내보내야 합니다"
    );
}

#[test]
fn a_map_gives_back_the_places_it_may_no_longer_fill() {
    const ENTRIES: usize = 4_000;
    let budget = Arc::new(Budget::firm(ENTRIES * UNIT));
    let mut map = BoundedMap::new(ENTRIES);
    map.claim(Leftover::of(budget.clone()).claim(ENTRIES * UNIT));
    let settings = Share::new(budget);
    let mut next = 0;
    for left in [ENTRIES, ENTRIES / 2, ENTRIES / 100, 0, ENTRIES] {
        assert!(settings.resize(settings.held(), (ENTRIES - left) * UNIT));
        for _ in 0..2 * ENTRIES {
            next += 1;
            map.put(next, next);
        }
        let (places, heads) = (map.nodes.slots.capacity(), map.nodes.heads.len());
        assert!(
            (left..=left + left / 8).contains(&places),
            "{left}: {places}"
        );
        assert!(heads <= places.next_power_of_two(), "{places}: {heads}");
        let found = |key: &u32| map.peek(key) == Some(key);
        assert_eq!(map.iter().filter(|(key, _)| found(key)).count(), left);
    }
}

#[test]
fn a_map_emptied_of_most_entries_gives_their_places_back() {
    let mut map = BoundedMap::new(1_000);
    (0..1_000).for_each(|key| map.put(key, key));
    map.retain(|key, _| key % 100 == 99);
    map.put(1_000, 1_000);
    assert_eq!(map.nodes.slots.capacity(), 22);
    let evicted = std::iter::from_fn(|| map.evict());
    let expected = (99..1_000).step_by(100).chain([1_000]);
    assert!(evicted.eq(expected.map(|key| (key, key))));
}

#[test]
fn a_full_map_has_a_place_for_each_entry_and_no_more() {
    for (cap, budget) in [(10, 10_000), (10_000, 10)] {
        let mut map = BoundedMap::weighted(cap, budget * UNIT, RandomState::new());
        (0..100).for_each(|key| map.put(key, key));
        assert_eq!((map.len(), map.nodes.slots.capacity()), (10, 10));
    }
}

#[test]
fn a_map_keeps_places_it_cannot_fill_until_they_are_an_eighth_too_many() {
    for entries in [1_000, 700] {
        let budget = Arc::new(Budget::firm(1_000 * UNIT));
        let mut map = BoundedMap::new(1_000);
        map.claim(Leftover::of(budget.clone()).claim(1_000 * UNIT));
        (0..1_000).for_each(|key| map.put(key, ()));
        map.retain(|key, _| *key < entries);
        let settings = Share::new(budget);
        for (left, places) in [(1_000, 1_000), (889, 1_000), (888, 888), (800, 888)] {
            assert!(settings.resize(settings.held(), (1_000 - left) * UNIT));
            (0..1_000).for_each(|_| map.put(0, ()));
            let held = (map.len(), map.nodes.slots.capacity());
            assert_eq!(held, (left.min(entries), places));
        }
    }
}
