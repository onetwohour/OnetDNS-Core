use std::alloc::System;
use std::collections::hash_map::{Entry, RandomState};
use std::collections::{BTreeMap, HashMap};

use onetdns_core::bounded_map::BoundedMap;
use onetdns_core::memory::{map_entry_bytes, tree_held_bytes, CountedMap};
use onetdns_core::order::UNIT;
use onetdns_core::test_alloc::{self, Counting};
use onetdns_core::{shrink_if_sparse, KeyCounts};

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

/// Just past 7/16 of a power of two, where doubling to clear tombstones leaves most slots.
const SIZES: [usize; 3] = [897, 1_000, 1_500];

/// Enough for the tombstones to make a full table double.
const ROUNDS: u64 = 30;

const EMPTIED: [(u64, u64); 6] = [(1, 0), (3, 1), (56, 6), (56, 56), (896, 1), (897, 400)];

#[test]
fn counted_maps_hold_what_they_count() {
    let mut lowered = false;
    for (fill, left) in EMPTIED {
        for by_entry in [false, true] {
            let mut held = 0;
            let kept = test_alloc::kept(|| {
                let mut map = CountedMap::default();
                for key in 0..fill {
                    map.insert(key, [0u8; 20]);
                }
                let full = map.capacity();
                for key in left..fill {
                    if !by_entry {
                        map.remove(&key);
                    } else if let Entry::Occupied(entry) = map.entry(key) {
                        entry.remove();
                    }
                }
                lowered |= map.capacity() < full;
                held = map.held();
                map
            });
            assert!(
                kept <= held && held - kept <= 16,
                "{fill}개에서 {left}개가 남은 CountedMap 이 {kept}바이트를 쥐었습니다. 셈은 \
                 {held}바이트입니다"
            );
            let least = left as usize * CountedMap::<u64, [u8; 20]>::LEAST_ENTRY_BYTES;
            assert!(
                kept >= least,
                "{fill}개에서 {left}개가 남은 CountedMap 이 {kept}바이트를 쥐었습니다. 항목마다 \
                 적어도 쥔다고 센 양의 합은 {least}바이트입니다"
            );
        }
    }
    assert!(
        lowered,
        "대조군이 무효입니다. 제거가 HashMap::capacity 를 낮추지 않았습니다"
    );
}

#[test]
fn sparse_tables_give_back_what_removals_left() {
    for (fill, left) in [(56u64, 6u64), (896, 100), (1_500, 7)] {
        let kept = test_alloc::kept(|| {
            let mut table = HashMap::new();
            for key in 0..fill {
                table.insert(key, [0u8; 20]);
            }
            for key in left..fill {
                table.remove(&key);
                shrink_if_sparse(&mut table);
            }
            table
        });
        let counted = left as usize * map_entry_bytes::<(u64, [u8; 20])>();
        assert!(
            kept <= counted,
            "{fill}개에서 {left}개가 남은 HashMap 이 {kept}바이트를 쥐었습니다. 셈은 \
             {counted}바이트입니다"
        );
    }
}

#[test]
fn full_tables_keep_no_more_than_counted() {
    for size in SIZES {
        let entries = size as u64;
        let kept = test_alloc::kept(|| {
            let mut table = HashMap::new();
            for key in 0..ROUNDS * entries {
                if key >= entries {
                    table.remove(&(key - entries));
                }
                table.insert(key, 0u64);
            }
            table
        });
        let counted = size * map_entry_bytes::<(u64, u64)>();
        assert!(
            kept <= counted,
            "항목 {size}개인 HashMap 이 {kept}바이트를 쥐었습니다. 셈은 {counted}바이트입니다"
        );

        let kept = test_alloc::kept(|| {
            let mut map = BoundedMap::new(size);
            for key in 0..ROUNDS * entries {
                map.put(key, 0u64);
            }
            map
        });
        let counted = size * BoundedMap::<u64, u64>::ENTRY_BYTES;
        assert!(
            kept <= counted,
            "항목 {size}개인 BoundedMap 이 {kept}바이트를 쥐었습니다. 셈은 {counted}바이트입니다"
        );

        // An odd multiplier is a bijection, so keys stay distinct.
        let scattered = |order: u64| u128::from(order.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let kept = test_alloc::kept(|| {
            let mut tree = BTreeMap::new();
            for order in 0..ROUNDS * entries {
                if order >= entries {
                    tree.remove(&scattered(order - entries));
                }
                tree.insert(scattered(order), 0u128);
            }
            tree
        });
        let counted = tree_held_bytes::<u128, u128>(size);
        assert!(
            kept <= counted,
            "항목 {size}개인 BTreeMap 이 {kept}바이트를 쥐었습니다. 셈은 {counted}바이트입니다"
        );
    }
}

#[test]
fn small_trees_keep_no_more_than_counted() {
    for size in 1..=64 {
        let kept = test_alloc::kept(|| {
            let mut tree = BTreeMap::new();
            for key in 0..size {
                tree.insert(key, 0u128);
            }
            tree
        });
        let counted = tree_held_bytes::<u128, u128>(size as usize);
        assert!(kept <= counted, "{size}: {kept} > {counted}");
    }
}

#[test]
fn a_map_grows_straight_to_the_most_that_its_budget_admits() {
    let peak = |cap, budget: usize| {
        test_alloc::peak(|| {
            let hasher = RandomState::new();
            let mut map = BoundedMap::weighted(cap, budget * UNIT, hasher);
            (0..10).for_each(|key: u32| map.put(key, key));
            assert_eq!(map.len(), 10);
            map
        })
    };
    assert_eq!(peak(10_000, 10), peak(10, 10));
}

#[test]
fn counters_tell_the_bytes_they_hold() {
    let bytes = KeyCounts::new(1_000).bytes();
    assert_eq!(bytes, test_alloc::kept(|| KeyCounts::new(1_000)));
}
