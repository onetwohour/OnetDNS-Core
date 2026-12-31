use super::*;
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;

use crate::memory::{Budget, Leftover, Share};
use crate::BoundedMap;

/// The same policy over plain collections.
struct Reference {
    cap: usize,
    budget: usize,
    small_cap: usize,
    small_budget: usize,
    small: VecDeque<u16>,
    main: VecDeque<u16>,
    entries: HashMap<u16, (u32, u8, u16)>,
    ghost: Option<Vec<Digest>>,
}

impl Reference {
    fn new(cap: usize, budget: usize) -> Self {
        Self {
            cap,
            budget,
            small_cap: cap / 10,
            small_budget: (budget / 10).max(budget / cap).max(1),
            small: VecDeque::new(),
            main: VecDeque::new(),
            entries: HashMap::new(),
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
                let cap = self.cap - self.small_cap;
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
fn randomized_operations_match_reference_model() {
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
        let hasher = RandomState::new();
        let digest = |key: u16| hasher.hash_one(key) as Digest;
        let mut map = BoundedMap::weighted(capacity, budget * UNIT, hasher.clone());
        let mut reference = Reference::new(capacity, budget);
        let mut state = 0x6a09_e667_f3bc_c909u64;

        for step in 0..20_000u32 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let key = ((state >> 32) as u16) & 63;
            let weight = 1 + (state >> 48) as u16 % heaviest;
            let bytes = usize::from(weight - 1) * UNIT + 1 + (state >> 16) as usize % UNIT;
            match state & 15 {
                0..=6 => {
                    reference.put(key, step, weight, &digest);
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
                    let expected = reference.evict(&digest);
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
                    let few = step % 2 == 0;
                    let keep = |key: u16| {
                        let part = u32::from(key) ^ step;
                        if few {
                            part % 8 == 0
                        } else {
                            part % 4 != 0
                        }
                    };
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
fn an_entry_weighs_at_least_a_unit_and_the_smallest_budget_takes_one() {
    let mut order = Order::<u32>::weighted(10, 5 * UNIT);
    let weights = [0, 1, UNIT, UNIT + 1].map(|bytes| order.weigh(bytes));
    assert_eq!(weights, [Some(1), Some(1), Some(1), None]);
}

#[test]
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
fn a_shrunk_claim_is_given_back_over_the_next_stores() {
    const ENTRIES: usize = 1000;
    let budget = Arc::new(Budget::firm(ENTRIES * UNIT));
    let leftover = Leftover::of(budget.clone());
    let claim = leftover.claim(ENTRIES * UNIT);
    let mut map = BoundedMap::new(ENTRIES);
    map.claim(claim.clone());
    let settings = Share::new(budget);
    let mut key = 0u32;
    for left in [ENTRIES, 100, 0, ENTRIES] {
        assert!(settings.resize(settings.held(), (ENTRIES - left) * UNIT));
        for _ in 0..ENTRIES + 10 {
            let room = claim.room(ENTRIES, map.len(), 1);
            let expected = room.min(map.len() + 1);
            key += 1;
            map.put_weighted(key, (), UNIT);
            assert_eq!(map.len(), expected);
        }
        assert_eq!(map.len(), left, "몫이 바뀐 뒤 그 몫에 맞지 않습니다");
    }
}

#[test]
fn a_heavy_entry_makes_a_shrunk_store_give_back_many_times_its_weight() {
    let budget = Arc::new(Budget::firm(1_000 * UNIT));
    let leftover = Leftover::of(budget.clone());
    let claim = leftover.claim(1_000 * UNIT);
    let mut map = BoundedMap::new(1_000);
    map.claim(claim.clone());
    (0..1_000).for_each(|key| map.put(key, ()));
    let settings = Share::new(budget);
    assert!(settings.resize(0, 1_000 * UNIT));
    for weight in [1, 5] {
        let room = claim.room(1_000, map.len(), weight);
        map.put_weighted(1_000, (), weight * UNIT);
        assert_eq!(map.len(), room + 1 - weight);
        map.pop(&1_000);
    }
}

#[test]
fn a_store_tells_its_limit_in_bytes() {
    for budget in [0, 1, 100] {
        let order = Order::<u32>::weighted(10, budget * UNIT);
        assert_eq!(order.limit(), budget * UNIT);
    }
}

#[test]
fn a_store_remembers_no_more_than_its_budget_admits() {
    for (cap, budget) in [(1_000_000, 100), (100, 1_000_000)] {
        let mut order: Order<u32> = Order::weighted(cap, budget * UNIT);
        order.remember(1);
        assert!(order.recall(1) && !order.recall(1));
        assert_eq!(order.ghost.len(), (cap - cap / 10).min(budget));
    }
    let mut order: Order<u32> = Order::counted(1_000);
    let mut left = |units| {
        order.set_budget(units);
        order.remember(1);
        order.ghost.len()
    };
    assert_eq!(
        [900, 450, 449, 224, 223, 0, 100, 200, 201].map(&mut left),
        [900, 900, 449, 449, 223, 0, 100, 100, 201]
    );
}

#[test]
fn the_heaviest_entry_is_kept_and_a_heavier_one_is_not() {
    for budget in [1, 9, 100, 1 << 20] {
        let mut map = BoundedMap::weighted(1_000, budget * UNIT, RandomState::new());
        map.put_weighted(1, (), map.heaviest() + 1);
        assert_eq!(map.len(), 0, "{budget}");
        map.put_weighted(1, (), map.heaviest());
        assert_eq!(map.len(), 1, "{budget}");
    }
}

#[test]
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

#[derive(Default)]
struct Shelf {
    places: Vec<Place<usize>>,
    labels: Vec<u32>,
}

impl Shelf {
    fn add(&mut self, label: u32) -> usize {
        self.places.push(Place::default());
        self.labels.push(label);
        self.labels.len() - 1
    }
}

impl Places<usize> for Shelf {
    fn place(&mut self, at: usize) -> &mut Place<usize> {
        &mut self.places[at]
    }

    fn digest(&self, at: usize) -> Digest {
        self.labels[at]
    }
}

struct Ordered {
    order: Order<usize>,
    shelf: Shelf,
    held: HashMap<u32, usize>,
}

impl Ordered {
    fn new() -> Self {
        Self {
            order: Order::weighted(16, 24 * UNIT),
            shelf: Shelf::default(),
            held: HashMap::new(),
        }
    }

    fn evict(&mut self) -> Option<u32> {
        let at = self.order.evict(&mut self.shelf, |_, _| false)?;
        let label = self.shelf.labels[at];
        assert_eq!(self.held.remove(&label), Some(at));
        Some(label)
    }

    fn put(&mut self, label: u32, weight: u16, replace: bool) -> Vec<u32> {
        let mut gone = Vec::new();
        if let Some(at) = self.held.get(&label).copied() {
            if replace {
                let new = self.shelf.add(label);
                self.order.succeed(&mut self.shelf, at, new, weight);
                self.held.insert(label, new);
            } else {
                self.shelf.place(at).count_use();
                self.order.reweigh(&mut self.shelf, at, weight);
            }
            while self.order.is_over() {
                gone.extend(self.evict());
            }
            return gone;
        }
        let main = self.order.recall(label);
        while !self.order.has_room(weight) {
            gone.extend(self.evict());
        }
        let at = self.shelf.add(label);
        self.order.push(&mut self.shelf, at, weight, main);
        self.held.insert(label, at);
        gone
    }
}

#[test]
fn a_successor_keeps_the_place_of_the_entry_it_replaces() {
    let mut replaced = Ordered::new();
    let mut updated = Ordered::new();
    let mut rng = crate::fuzz::Rng::new(0x510e_527f_ade6_82d1);
    for _ in 0..20_000 {
        let label = 1 + rng.below(32) as u32;
        let weight = 1 + rng.below(2) as u16;
        match rng.below(8) {
            0..=4 => assert_eq!(
                replaced.put(label, weight, true),
                updated.put(label, weight, false),
                "바꾼 항목이 옛 항목의 자리와 쓰인 횟수를 물려받지 않았습니다"
            ),
            5 => {
                for ordered in [&mut replaced, &mut updated] {
                    if let Some(at) = ordered.held.get(&label).copied() {
                        ordered.shelf.place(at).count_use();
                    }
                }
            }
            6 => {
                for ordered in [&mut replaced, &mut updated] {
                    if let Some(at) = ordered.held.remove(&label) {
                        ordered.order.remove(&mut ordered.shelf, at);
                    }
                }
            }
            _ => assert_eq!(replaced.evict(), updated.evict()),
        }
        assert_eq!(replaced.order.len(), updated.held.len());
        assert_eq!(replaced.order.small.len, updated.order.small.len);
        assert_eq!(replaced.order.small.weight, updated.order.small.weight);
        assert_eq!(replaced.order.units(), updated.order.units());
    }
}

#[test]
fn clearing_hands_back_both_queues() {
    let mut order = Order::counted(20);
    let mut shelf = Shelf::default();
    for label in 0..6 {
        let at = shelf.add(label);
        order.push(&mut shelf, at, 1, label % 2 == 0);
    }
    let mut handed: Vec<usize> = Vec::new();
    for first in order.clear() {
        let mut next = first;
        while let Some(at) = next {
            handed.push(at);
            next = shelf.places[at].next;
        }
    }
    handed.sort_unstable();
    assert_eq!(handed, [0, 1, 2, 3, 4, 5]);
    assert!(order.is_empty() && order.units() == 0);
}
