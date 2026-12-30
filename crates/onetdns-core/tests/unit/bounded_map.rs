use super::*;
use std::collections::{HashMap as ReferenceMap, HashSet, VecDeque};
use std::hash::Hasher;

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
        let mut hasher = IdentityHasher::default();
        value.hash(&mut hasher);
        seen.insert((hasher.finish() >> 57) as u8);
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
/// Larger indexes, or a free link beside the node, would cost more memory per entry.
fn node_links_stay_compact() {
    assert_eq!(
        size_of::<Slot<Box<[u8]>, [u8; 16]>>(),
        48,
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
fn keys_seen_once_do_not_push_out_keys_in_use() {
    let mut m = BoundedMap::new(10);
    for key in 0..10u32 {
        m.put(key, key);
    }
    for key in 0..5u32 {
        m.get(&key);
    }
    for key in 100..1_000u32 {
        m.put(key, key);
    }
    for key in 0..5u32 {
        assert!(
            m.contains_key(&key),
            "한 번만 온 키가 쏟아져도 쓰던 키 {key}는 남아야 합니다"
        );
    }
    assert_eq!(m.len(), 10);
}

#[test]
fn a_key_back_soon_after_eviction_skips_the_small_queue() {
    let mut m = BoundedMap::new(4);
    for key in 1..=5u32 {
        m.put(key, key);
    }
    assert!(!m.contains_key(&1));
    m.put(1, 1);
    for key in 6..100u32 {
        m.put(key, key);
    }
    assert!(
        m.contains_key(&1),
        "방금 밀려났다 돌아온 키는 main 큐로 들어가 한 번만 온 키들보다 오래 남아야 합니다"
    );
}

#[test]
fn one_eviction_keeps_a_bounded_number_of_entries() {
    let mut m = BoundedMap::new(100);
    for key in 0..100u32 {
        m.put(key, key);
        m.get(&key);
    }
    m.put(1_000, 1_000);
    let bound = MAX_KEPT_PER_EVICTION;
    assert!(
        !m.contains_key(&bound),
        "쓴 항목을 {bound}개 남긴 뒤에는 다음 항목을 내보내야 합니다"
    );
    assert!((0..bound).all(|key| m.contains_key(&key)));
    assert_eq!(m.len(), 100);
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
fn evict_takes_the_oldest_unused_entry() {
    let mut m = BoundedMap::new(3);
    m.put(1, 10);
    m.put(2, 20);
    m.put(3, 30);
    assert_eq!(m.get(&1), Some(&10));

    assert_eq!(m.evict(), Some((2, 20)));
    assert_eq!(m.len(), 2);
    assert_eq!(m.get(&2), None);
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
fn evict_with_counts_uses_the_map_did_not_see() {
    let mut map = BoundedMap::new(8);
    for key in 0..8 {
        map.put(key, ());
    }
    assert_eq!(
        map.evict_with(|key, _| *key == 0).map(|(key, _)| key),
        Some(1)
    );
    assert!(map.contains_key(&0));

    let mut map = BoundedMap::new(40);
    for key in 0..40 {
        map.put(key, ());
    }
    assert!(
        map.evict_with(|_, _| true).is_some(),
        "모두 쓰였다고 해도 한 번에 지키는 수에는 상한이 있어야 합니다"
    );
    assert_eq!(map.len(), 39);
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
/// Mixing them up would serve another name's answer.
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

/// The same policy over plain collections, using the map's own digests for the ghost. Entries
/// hold their value, use count, and weight.
struct Reference {
    cap: usize,
    budget: usize,
    small_cap: usize,
    small_budget: usize,
    small: VecDeque<u16>,
    main: VecDeque<u16>,
    entries: ReferenceMap<u16, (u32, u8, u16)>,
    ghost: Option<Vec<Digest>>,
}

impl Reference {
    fn new(cap: usize, budget: usize) -> Self {
        Self {
            cap,
            budget,
            small_cap: (cap / 10).max(1),
            small_budget: (budget / 10).max(budget / cap).max(1),
            small: VecDeque::new(),
            main: VecDeque::new(),
            entries: ReferenceMap::new(),
            ghost: None,
        }
    }

    fn slot(ghost: &[Digest], digest: Digest) -> usize {
        ((u64::from(digest) * ghost.len() as u64) >> 32) as usize
    }

    fn weight_of(&self, queue: &VecDeque<u16>) -> usize {
        queue
            .iter()
            .map(|key| usize::from(self.entries[key].2))
            .sum()
    }

    fn weight(&self) -> usize {
        self.entries
            .values()
            .map(|entry| usize::from(entry.2))
            .sum()
    }

    fn use_key(&mut self, key: u16) -> Option<u32> {
        let (value, uses, _) = self.entries.get_mut(&key)?;
        *uses = (*uses + 1).min(MAX_USES);
        Some(*value)
    }

    fn put(&mut self, key: u16, value: u32, weight: u16, digest_of: &dyn Fn(u16) -> Digest) {
        let weight = weight.max(1);
        let digest = digest_of(key);
        if self.use_key(key).is_some() {
            if usize::from(weight) > self.small_budget {
                self.pop(key);
                return;
            }
            let entry = self.entries.get_mut(&key).unwrap();
            (entry.0, entry.2) = (value, weight);
            while self.weight() > self.budget && self.evict(digest_of).is_some() {}
            return;
        }
        if usize::from(weight) > self.small_budget {
            return;
        }
        let main = match &mut self.ghost {
            Some(ghost) => {
                let slot = Self::slot(ghost, digest);
                let remembered = ghost[slot] == digest;
                if remembered {
                    ghost[slot] = 0;
                }
                remembered
            }
            None => false,
        };
        while self.entries.len() >= self.cap || self.weight() + usize::from(weight) > self.budget {
            if self.evict(digest_of).is_none() {
                break;
            }
        }
        self.entries.insert(key, (value, 0, weight));
        if main {
            self.main.push_front(key);
        } else {
            self.small.push_front(key);
        }
    }

    fn evict(&mut self, digest_of: &dyn Fn(u16) -> Digest) -> Option<(u16, u32)> {
        let mut kept = 0;
        loop {
            let at_share = self.small.len() >= self.small_cap
                || self.weight_of(&self.small) >= self.small_budget;
            let from_small = !self.small.is_empty() && (at_share || self.main.is_empty());
            let queue = if from_small {
                &mut self.small
            } else {
                &mut self.main
            };
            let key = queue.pop_back()?;
            let uses = &mut self.entries.get_mut(&key).unwrap().1;
            if kept < MAX_KEPT_PER_EVICTION && *uses > 0 {
                if !from_small {
                    *uses -= 1;
                }
                kept += 1;
                self.main.push_front(key);
                continue;
            }
            if from_small {
                let cap = (self.cap - (self.cap / 10).max(1)).max(1);
                let ghost = self.ghost.get_or_insert_with(|| vec![0; cap]);
                let digest = digest_of(key);
                let slot = Self::slot(ghost, digest);
                ghost[slot] = digest;
            }
            return Some((key, self.entries.remove(&key).unwrap().0));
        }
    }

    fn pop(&mut self, key: u16) -> Option<u32> {
        let (value, _, _) = self.entries.remove(&key)?;
        self.small.retain(|candidate| *candidate != key);
        self.main.retain(|candidate| *candidate != key);
        Some(value)
    }
}

#[test]
fn randomized_operations_match_reference_model() {
    // Count, budget, and the heaviest weight put; with weight 1 the budget never binds.
    let shapes = [
        (1usize, 1usize, 1u16),
        (2, 2, 1),
        (8, 8, 1),
        (40, 40, 1),
        (8, 40, 6),
        (40, 120, 14),
        (40, 400, 50),
    ];
    for (capacity, budget, heaviest) in shapes {
        let mut map = BoundedMap::weighted(capacity, budget * UNIT, RandomState::new());
        let mut reference = Reference::new(capacity, budget);
        let mut state = 0x6a09_e667_f3bc_c909u64;

        for step in 0..20_000u32 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let key = ((state >> 32) as u16) & 63;
            let weight = 1 + (state >> 48) as u16 % heaviest;
            // Any size within the weight's last unit rounds up to the weight.
            let bytes = usize::from(weight - 1) * UNIT + 1 + (state >> 16) as usize % UNIT;
            match state & 15 {
                0..=6 => {
                    reference.put(key, step, weight, &|key| map.key_hash(&key));
                    if heaviest == 1 {
                        map.put(key, step);
                    } else {
                        map.put_weighted(key, step, bytes);
                    }
                }
                7..=10 => {
                    assert_eq!(map.get(&key).copied(), reference.use_key(key));
                }
                11..=12 => {
                    assert_eq!(map.pop(&key), reference.pop(key));
                }
                13 => {
                    let expected = reference.evict(&|key| map.key_hash(&key));
                    assert_eq!(map.evict(), expected);
                }
                14 if step % 257 == 0 => {
                    map.clear();
                    reference.small.clear();
                    reference.main.clear();
                    reference.entries.clear();
                    if let Some(ghost) = &mut reference.ghost {
                        ghost.fill(0);
                    }
                }
                14 if step % 7 == 0 => {
                    // Survivors change only in value; order and use counts stay the same.
                    let keep = |key: u16| (u32::from(key) ^ step) % 4 != 0;
                    map.retain(|key, value| {
                        *value = value.wrapping_add(1);
                        keep(*key)
                    });
                    reference.entries.retain(|key, (value, _, _)| {
                        *value = value.wrapping_add(1);
                        keep(*key)
                    });
                    let entries = &reference.entries;
                    reference.small.retain(|key| entries.contains_key(key));
                    reference.main.retain(|key| entries.contains_key(key));
                }
                15 => {
                    // Editing must not count as a use, or a later eviction would keep this key.
                    if let Some(value) = map.peek_mut(&key) {
                        *value = step;
                    }
                    if let Some((value, _, _)) = reference.entries.get_mut(&key) {
                        *value = step;
                    }
                }
                _ => {}
            }

            assert_eq!(map.len(), reference.entries.len());
            assert_eq!(map.small.len, reference.small.len());
            assert_eq!(map.small.weight, reference.weight_of(&reference.small));
            assert_eq!(map.units(), reference.weight());
            assert!(map.units() <= budget, "가중치 합이 예산을 넘었습니다");
            assert_eq!(map.is_empty(), reference.entries.is_empty());
            for candidate in 0..64u16 {
                assert_eq!(
                    map.peek(&candidate),
                    reference.entries.get(&candidate).map(|(value, _, _)| value)
                );
                assert_eq!(
                    map.contains_key(&candidate),
                    reference.entries.contains_key(&candidate)
                );
            }
        }
    }
}

#[test]
fn a_budget_smaller_than_one_unit_holds_nothing() {
    let mut map = BoundedMap::weighted(4, UNIT - 1, RandomState::new());
    map.put_weighted(1u32, 1u32, 1);
    assert!(map.is_empty(), "예산보다 무거운 값을 받았습니다");
}

#[test]
/// Room for a value heavier than the small queue's share would come out of the main queue, so a
/// flood of such values seen once would push out the values in use.
fn a_value_heavier_than_the_small_share_is_refused_without_evicting() {
    let mut map = BoundedMap::weighted(100, 100 * UNIT, RandomState::new());
    for key in 0..95u32 {
        map.put(key, key);
    }

    map.put_weighted(1000, 0, 10 * UNIT + 1);
    assert!(!map.contains_key(&1000));
    assert_eq!(map.len(), 95, "거절한 값이 다른 항목을 밀어냈습니다");

    map.put_weighted(1001, 0, 10 * UNIT);
    assert!(
        map.contains_key(&1001),
        "작은 큐 몫만큼 무거운 값은 받아야 합니다"
    );
    assert!(map.units() <= 100);

    let mut gone = Vec::new();
    map.put_weighted_with(
        1001,
        1,
        10 * UNIT + 1,
        |_, _| false,
        |key, val| {
            gone.push((key, val));
        },
    );
    assert!(
        !map.contains_key(&1001),
        "너무 무거운 값으로 덮어쓴 키에 옛 값이 남았습니다"
    );
    assert_eq!(
        gone,
        [(1001, 0), (1001, 1)],
        "지운 옛 값과 거절한 새 값을 모두 알려야 합니다"
    );
}

#[test]
/// Entries far lighter than the budget allows leave the count to bind. The small queue must
/// still stop at a tenth of the count, or keys seen once would push out the keys in use.
fn light_keys_seen_once_leave_the_used_ones_in_place() {
    let mut map = BoundedMap::weighted(100, 100 * 20 * UNIT, RandomState::new());
    for key in 0..10u32 {
        map.put_weighted(key, key, UNIT);
        map.get(&key);
    }
    for key in 1_000..11_000u32 {
        map.put_weighted(key, key, UNIT);
    }
    let kept = (0..10u32).filter(|key| map.contains_key(key)).count();
    assert_eq!(kept, 10, "한 번만 온 키들이 쓰이는 키를 밀어냈습니다");
}

#[test]
/// A caller that also keeps the entries elsewhere must hear of each one that leaves, or its copy
/// would outgrow the map.
fn put_weighted_with_reports_every_entry_that_leaves() {
    let mut map = BoundedMap::weighted(16, 16 * 4 * UNIT, RandomState::new());
    let mut copy = HashSet::new();
    let mut state = 0x3c6e_f372_fe94_f82bu64;
    for step in 0..20_000u32 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let key = ((state >> 32) as u16) & 63;
        // Up to about three times the small queue's share, so some values are refused.
        let bytes = 1 + (state >> 48) as usize % (16 * UNIT);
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
/// A key may hold what readers of its entry need, so the replaced entry leaves with its own key.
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
        UNIT,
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
/// Uses only the caller sees keep an entry one more round, as in `evict_with`.
fn put_weighted_with_counts_the_callers_uses() {
    let mut map = BoundedMap::new(2);
    map.put(1u32, 1u32);
    map.put(2, 2);
    let mut gone = Vec::new();
    map.put_weighted_with(3, 3, UNIT, |key, _| *key == 1, |key, _| gone.push(key));
    assert_eq!(
        gone,
        [2],
        "쓰인 항목 대신 쓰이지 않은 항목을 내보내야 합니다"
    );
}
