//! The heap full tables keep, measured against `memory::map_entry_bytes`, `memory::tree_bytes` and
//! `BoundedMap::ENTRY_BYTES`.

use std::collections::{BTreeMap, HashMap};

use onetdns_core::bounded_map::BoundedMap;
use onetdns_core::memory::{map_entry_bytes, tree_bytes};
use onetdns_core::test_alloc::{self, Counting};

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Entries just past 7/16 of a power of two, where a table that doubles to clear its tombstones
/// ends with the most slots per entry, and two counts further past it.
const SIZES: [usize; 3] = [897, 1_000, 1_500];

/// How many times over a full table replaces its entries, enough for its tombstones to make it
/// double.
const ROUNDS: u64 = 30;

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

        // An odd multiplier is a bijection, so keys stay distinct and leave the tree from all over.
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
        let (first, each) = tree_bytes::<u128, u128>();
        let counted = first + size * each;
        assert!(
            kept <= counted,
            "항목 {size}개인 BTreeMap 이 {kept}바이트를 쥐었습니다. 셈은 {counted}바이트입니다"
        );
    }
}
