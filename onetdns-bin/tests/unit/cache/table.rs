use super::*;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::Uptime;

use crate::cache::entry::StructuredEntry;
use crate::cache::store::ENTRY_ALLOWANCE;
use crate::cache::testing::rec;

impl Table {
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.state.lock_recover().order.len())
            .sum()
    }

    pub(crate) fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Every entry with the bytes it was charged, shard by shard.
    pub(crate) fn charged(&self) -> Vec<Vec<usize>> {
        self.shards
            .iter()
            .map(|shard| {
                let state = shard.state.lock_recover();
                let charged = state.order.iter().map(|(slot, ())| {
                    let slot = slot.slot();
                    slot_bytes(slot.key.as_slice(), &slot.entry)
                });
                charged.collect()
            })
            .collect()
    }
}

fn key(index: usize) -> CacheKey {
    CacheKey::from_normalized_bytes(format!("key-{index}").into_bytes().into_boxed_slice())
}

/// An answer that names its key by its rcode, so a read can tell whose entry it got.
fn answer(index: usize) -> Arc<StructuredEntry> {
    Arc::new(StructuredEntry {
        answers: vec![rec("table.test", 300)].into_boxed_slice(),
        authorities: Box::new([]),
        additionals: Box::new([]),
        inserted: Uptime::now(),
        lifetime_secs: 300,
        rcode: index as u16,
        authentic: false,
    })
}

fn put(table: &Table, index: usize, entry: Arc<StructuredEntry>) {
    let key = key(index);
    let entry = Entry::Structured(entry);
    let bytes = slot_bytes(key.as_slice(), &entry);
    table.write(key.as_slice(), |shard| shard.put(key.clone(), entry, bytes));
}

fn rcode(table: &Table, index: usize) -> Option<u16> {
    match &*table.find(key(index).as_slice())? {
        Entry::Structured(entry) => Some(entry.rcode),
        _ => None,
    }
}

impl Table {
    /// The keys and answers the orders hold, read under the shard locks rather than as a read.
    fn held(&self) -> Vec<(CacheKey, Option<u16>)> {
        self.shards
            .iter()
            .flat_map(|shard| {
                let state = shard.state.lock_recover();
                let held: Vec<_> = state
                    .order
                    .iter()
                    .map(|(slot, ())| {
                        let slot = slot.slot();
                        let rcode = match &slot.entry {
                            Entry::Structured(entry) => Some(entry.rcode),
                            _ => None,
                        };
                        (slot.key.clone(), rcode)
                    })
                    .collect();
                held
            })
            .collect()
    }
}

#[test]
fn an_overwrite_replaces_the_entry_a_read_finds() {
    let table = Table::new(8, 1, ENTRY_ALLOWANCE);
    put(&table, 1, answer(1));
    assert_eq!(rcode(&table, 1), Some(1));
    put(&table, 1, answer(7));
    assert_eq!(rcode(&table, 1), Some(7), "덮어쓴 항목을 읽어야 합니다");
    assert_eq!(table.len(), 1);
    assert_eq!(rcode(&table, 2), None);
}

#[test]
/// Evictions empty cells in the middle of runs; the rest of each run must stay reachable.
fn every_key_the_order_holds_stays_findable_through_evictions() {
    let table = Table::new(16, 1, ENTRY_ALLOWANCE);
    // Miri runs thousands of times slower; once the table is full, most steps still evict.
    let steps = if cfg!(miri) { 300 } else { 4_000 };
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for step in 0..steps {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let index = (state >> 33) as usize % 64;
        put(&table, index, answer(step));
        let held = table.held();
        for index in 0..64 {
            let key = key(index);
            assert_eq!(
                table.find(key.as_slice()).is_some(),
                held.iter().any(|(held, _)| *held == key),
                "{step}번째 쓰기 뒤 {index}번 키를 순서와 다르게 찾았습니다"
            );
        }
    }
}

#[test]
fn clear_removes_every_entry() {
    // Each shard holds every key, so none is evicted wherever the hash puts it.
    let table = Table::new(4 * 40, 4, ENTRY_ALLOWANCE);
    for index in 0..40 {
        put(&table, index, answer(index));
    }
    assert_eq!(table.clear(), 40);
    assert_eq!(table.len(), 0);
    assert!((0..40).all(|index| rcode(&table, index).is_none()));
    put(&table, 3, answer(3));
    assert_eq!(rcode(&table, 3), Some(3), "비운 뒤에도 저장해야 합니다");
}

#[test]
fn a_replaced_entry_is_freed_only_after_the_read_holding_it_ends() {
    // One entry, so any retired entry outweighs a tenth of the budget and is freed by the write.
    let table = Table::new(1, 1, ENTRY_ALLOWANCE);
    let first = answer(1);
    put(&table, 1, first.clone());
    // Taken in the scope, so a failed check ends the read and the writer can finish.
    std::thread::scope(|scope| {
        let reading = table.find(key(1).as_slice()).unwrap();
        let writer = scope.spawn(|| put(&table, 1, answer(2)));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !table.held().contains(&(key(1), Some(2))) {
            assert!(Instant::now() < deadline, "쓰기가 항목을 바꾸지 못했습니다");
            std::thread::yield_now();
        }
        // The writer has replaced the entry and is waiting for this read, or about to.
        let until = Instant::now() + Duration::from_millis(20);
        while Instant::now() < until {
            assert!(
                Arc::strong_count(&first) >= 2,
                "읽고 있는 항목을 해제했습니다"
            );
        }
        drop(reading);
        writer.join().unwrap();
    });
    assert_eq!(
        Arc::strong_count(&first),
        1,
        "읽기가 끝난 뒤에는 교체된 항목을 해제해야 합니다"
    );
}

#[test]
/// A read that got a freed or reused slot would see another key's entry, or crash.
fn reads_racing_writes_see_only_their_own_keys() {
    const KEYS: usize = 256;
    // Miri runs thousands of times slower; a few hundred steps still interleave the threads.
    let (reads, writes) = if cfg!(miri) {
        (400, 120)
    } else {
        (200_000, 60_000)
    };
    let clear_every = writes / 6;
    let table = Table::new(64, 4, ENTRY_ALLOWANCE);
    let hits = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for reader in 0..4usize {
            let (table, hits) = (&table, &hits);
            scope.spawn(move || {
                for step in 0..reads {
                    let index = (step * 7 + reader * 31) % KEYS;
                    if let Some(rcode) = rcode(table, index) {
                        assert_eq!(
                            usize::from(rcode) % KEYS,
                            index,
                            "다른 키의 항목을 읽었습니다"
                        );
                        hits.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
        for writer in 0..2usize {
            let table = &table;
            scope.spawn(move || {
                let mut state = 0x6a09_e667_f3bc_c909u64 ^ writer as u64;
                for step in 0..writes {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let index = (state >> 33) as usize % KEYS;
                    if step % clear_every == clear_every - 1 {
                        table.clear();
                    } else {
                        put(table, index, answer(index + KEYS * (step % 200)));
                    }
                }
            });
        }
    });
    assert!(
        hits.load(Ordering::Relaxed) > 0,
        "읽기가 한 번도 맞지 않았습니다"
    );
}
