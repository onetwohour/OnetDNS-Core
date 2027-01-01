use super::*;

use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use onetdns_core::order::UNIT;
use onetdns_core::test_threads::spawn;
use onetdns_core::{test_alloc, Uptime};

use crate::cache::entry::{Content, Kind};
use crate::cache::key::{FlightKey, NormalizedRequestKey};
use crate::cache::marks::Marks;
use crate::cache::testing::{address, query, OLD};
use crate::cache::ENTRY_ALLOWANCE;
use crate::outcome::Ticket;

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

    /// Of every entry that a read can reach, under the lock of its shard.
    fn each<T>(&self, read: impl Fn(&Entry) -> T) -> Vec<Vec<T>> {
        self.shards
            .iter()
            .map(|shard| {
                let _state = shard.state.lock_recover();
                // SAFETY: the lock.
                let cells = unsafe { &*shard.cells.load(Ordering::Relaxed) };
                let held = cells.0.iter();
                held.filter_map(|cell| cell.entry(Ordering::Relaxed))
                    // SAFETY: the lock.
                    .map(|at| read(unsafe { at.get() }))
                    .collect()
            })
            .collect()
    }

    pub(crate) fn most_bytes(&self) -> usize {
        let most = |shard: &Shard| {
            let order = &shard.state.lock_recover().order;
            order.limit() + order.cap() * Order::<EntryRef>::GHOST_BYTES
        };
        self.shards.iter().map(most).sum()
    }

    fn cells(&self) -> usize {
        let cells = |shard: &Shard| {
            let _state = shard.state.lock_recover();
            // SAFETY: the lock.
            unsafe { &*shard.cells.load(Ordering::Relaxed) }.0.len()
        };
        self.shards.iter().map(cells).sum()
    }

    pub(crate) fn charged(&self) -> Vec<Vec<usize>> {
        self.each(Entry::footprint)
    }
}

fn always(_: &Entry) -> u64 {
    u64::MAX
}

fn key(index: usize) -> FlightKey {
    let request = query(&format!("key-{index}.table.test"));
    NormalizedRequestKey::from_request(&request)
        .unwrap()
        .into_owned()
}

/// Told apart by how long it lasts.
fn entry(key: KeyRef<'_>, wire: &[u8], lifetime_secs: u32) -> Option<Box<Entry>> {
    Entry::new(Content {
        kind: Kind::Answer,
        key,
        wire,
        ede: &[],
        inserted: Uptime::now(),
        lifetime_secs,
        marks: Marks::default(),
    })
}

fn answer(key: KeyRef<'_>, index: usize, lifetime_secs: u32) -> Option<Box<Entry>> {
    let request = query(&format!("key-{index}.table.test"));
    let answer = address(&request, 300, OLD).try_encode().unwrap();
    entry(key, &answer, lifetime_secs)
}

fn put(table: &Table, index: usize, lifetime_secs: u32) -> Option<Ticket> {
    let key = key(index);
    let key = table.hashed(key.as_slice());
    let answered = |_: Option<&Entry>| answer(key, index, lifetime_secs);
    table.put(key, Uptime::now(), answered, always)
}

fn lifetime(table: &Table, index: usize) -> Option<u32> {
    let found = table.find(table.hashed(key(index).as_slice()))?;
    Some(found.lifetime_secs())
}

#[test]
fn an_overwrite_replaces_the_entry_a_read_finds() {
    let table = Table::new(8, 1, ENTRY_ALLOWANCE);
    put(&table, 1, 1);
    assert_eq!(lifetime(&table, 1), Some(1));
    put(&table, 1, 7);
    assert_eq!(lifetime(&table, 1), Some(7), "덮어쓴 항목을 읽어야 합니다");
    assert_eq!(table.len(), 1);
    assert_eq!(lifetime(&table, 2), None);
}

#[test]
fn a_ticket_finds_its_own_entry_and_never_a_later_one() {
    let table = Table::new(8, 1, ENTRY_ALLOWANCE);
    let first = put(&table, 1, 1).unwrap();
    let other = put(&table, 2, 2).unwrap();
    assert_eq!(table.find_again(first).unwrap().lifetime_secs(), 1);
    assert_eq!(table.find_again(other).unwrap().lifetime_secs(), 2);
    let second = put(&table, 1, 1).unwrap();
    assert!(
        table.find_again(first).is_none(),
        "교체된 항목을 찾았습니다"
    );
    assert!(table.find_again(second).is_some());
    let key = key(1);
    table.remove_if(table.hashed(key.as_slice()), |_| true);
    assert!(table.find_again(second).is_none());
    let third = put(&table, 1, 1).unwrap();
    assert!(table.find_again(second).is_none());
    assert!(table.find_again(third).is_some());
}

#[test]
fn a_writer_that_makes_nothing_leaves_what_it_saw() {
    let table = Table::new(8, 1, ENTRY_ALLOWANCE);
    let key = key(1);
    let key = table.hashed(key.as_slice());
    let seen = |table: &Table| {
        let mut seen = None;
        let see = |old: Option<&Entry>| {
            seen = old.map(Entry::lifetime_secs);
            None
        };
        let kept = table.put(key, Uptime::now(), see, always);
        assert_eq!(kept, None);
        seen
    };
    assert_eq!(seen(&table), None);
    put(&table, 1, 5);
    assert_eq!(seen(&table), Some(5));
    table.remove_if(key, |entry| entry.lifetime_secs() != 5);
    assert_eq!(lifetime(&table, 1), Some(5));
}

#[test]
fn an_entry_that_was_read_outlives_newer_ones_never_read() {
    let table = Table::new(8, 1, ENTRY_ALLOWANCE);
    put(&table, 0, 1);
    assert_eq!(lifetime(&table, 0), Some(1));
    for index in 1..40 {
        put(&table, index, 1);
    }
    assert_eq!(lifetime(&table, 1), None);
    assert_eq!(
        lifetime(&table, 0),
        Some(1),
        "읽은 항목을 먼저 내보냈습니다"
    );
}

#[test]
fn a_key_back_soon_after_eviction_outlives_newer_ones() {
    let table = Table::new(8, 1, ENTRY_ALLOWANCE);
    for index in 1..=9 {
        put(&table, index, 1);
    }
    assert_eq!(lifetime(&table, 1), None);
    for index in [1].into_iter().chain(10..40) {
        put(&table, index, 1);
    }
    assert_eq!(lifetime(&table, 9), None);
    assert_eq!(
        lifetime(&table, 1),
        Some(1),
        "곧 돌아온 키를 새 키로 다뤘습니다"
    );
}

#[test]
fn heavier_answers_for_held_keys_stay_within_the_budget() {
    let table = Table::new(40, 1, ENTRY_ALLOWANCE);
    for index in 0..40 {
        put(&table, index, 1);
    }
    let heavy = vec![0; 3 * ENTRY_ALLOWANCE];
    for index in 0..40 {
        let key = key(index);
        let key = table.hashed(key.as_slice());
        assert!(table
            .put(key, Uptime::now(), |_| entry(key, &heavy, 2), always)
            .is_some());
        let charged: usize = table.charged().concat().iter().sum();
        assert!(
            charged <= 40 * ENTRY_ALLOWANCE,
            "{index}번 키 뒤에 {charged}바이트"
        );
    }
}

#[test]
fn an_answer_too_heavy_to_keep_still_ends_the_one_before_it() {
    let table = Table::new(1, 1, ENTRY_ALLOWANCE);
    put(&table, 1, 1);
    let key = key(1);
    let key = table.hashed(key.as_slice());
    let heavy = vec![0; 2 * ENTRY_ALLOWANCE];
    let kept = table.put(key, Uptime::now(), |_| entry(key, &heavy, 2), always);
    assert_eq!(kept, None);
    assert_eq!(lifetime(&table, 1), None);
    assert_eq!(table.len(), 0);
}

#[test]
fn replaced_entries_wait_only_while_they_hold_less_than_a_tenth_of_the_budget() {
    let table = Table::new(8, 1, ENTRY_ALLOWANCE);
    for _ in 0..100 {
        put(&table, 1, 1);
        let state = table.shards[0].state.lock_recover();
        assert!(state.retired.bytes < 8 * ENTRY_ALLOWANCE / 10);
    }
}

#[test]
fn every_key_the_order_holds_stays_findable_through_evictions() {
    let table = Table::new(16, 1, ENTRY_ALLOWANCE);
    // Miri runs thousands of times slower; once the table is full, most steps still evict.
    let steps = if cfg!(miri) { 100 } else { 4_000 };
    let keys: Vec<FlightKey> = (0..64).map(key).collect();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    for step in 0..steps {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let index = (state >> 33) as usize % keys.len();
        let ticket = put(&table, index, step + 1).unwrap();
        assert!(table.find_again(ticket).is_some(), "{step}번째 쓰기");
        let held = |entry: &Entry| keys.iter().position(|key| entry.is_for(key.as_slice()));
        let held = table.each(held).concat();
        assert_eq!(held.len(), table.len());
        assert!(
            table.cells() >= 2 * table.len(),
            "표가 절반보다 많이 찼습니다"
        );
        for (index, key) in keys.iter().enumerate() {
            assert_eq!(
                table.find(table.hashed(key.as_slice())).is_some(),
                held.contains(&Some(index)),
                "{step}번째 쓰기 뒤 {index}번 키를 순서와 다르게 찾았습니다"
            );
        }
    }
}

#[test]
fn keys_of_the_same_hash_keep_an_entry_each() {
    let table = Table::new(16, 1, ENTRY_ALLOWANCE);
    let keys = [key(1), key(2)];
    let [one, two] = keys.each_ref().map(|held| {
        let shared = table.hashed(keys[0].as_slice());
        shared.map(|_| held.as_slice())
    });
    table.put(one, Uptime::now(), |_| answer(one, 1, 1), always);
    assert!(table.find(two).is_none(), "다른 키의 답을 찾았습니다");
    table.put(two, Uptime::now(), |_| answer(two, 2, 2), always);
    for (key, lifetime) in [(one, 1), (two, 2)] {
        assert_eq!(table.find(key).unwrap().lifetime_secs(), lifetime);
    }
}

#[test]
fn keys_spread_over_the_shards() {
    let table = Table::new(4_096, 16, ENTRY_ALLOWANCE);
    for index in 0..256 {
        put(&table, index, 1);
    }
    let used = table
        .charged()
        .iter()
        .filter(|shard| !shard.is_empty())
        .count();
    assert!(
        used > table.shard_count() / 2,
        "샤드 {used}개에만 들어갔습니다"
    );
}

#[test]
fn clear_removes_every_entry() {
    // Each shard holds every key, so none is evicted wherever the hash puts it.
    let table = Table::new(4 * 40, 4, ENTRY_ALLOWANCE);
    for index in 0..40 {
        put(&table, index, 1);
    }
    assert_eq!(table.clear(), 40);
    assert_eq!(table.len(), 0);
    assert!((0..40).all(|index| lifetime(&table, index).is_none()));
    put(&table, 3, 3);
    assert_eq!(lifetime(&table, 3), Some(3), "비운 뒤에도 저장해야 합니다");
}

#[test]
fn a_replaced_entry_is_freed_only_after_the_read_holding_it_ends() {
    let table = Table::new(1_024, 1, ENTRY_ALLOWANCE);
    // The last of these overwrites frees all that they replaced.
    let overwrites = table.readers.slots();
    put(&table, 1, 1);
    // Taken in the scope, so a failed check ends the read and the writer can finish.
    std::thread::scope(|scope| {
        let reading = table.find(table.hashed(key(1).as_slice())).unwrap();
        let mut writer = spawn(scope, || {
            let before = test_alloc::held();
            for _ in 0..overwrites {
                put(&table, 1, 2);
            }
            test_alloc::held() - before
        });
        assert!(writer.sleeps(), "읽고 있는 항목을 해제했습니다");
        assert_eq!(table.each(Entry::lifetime_secs).concat(), [2]);
        assert_eq!(reading.lifetime_secs(), 1);
        drop(reading);
        assert_eq!(
            writer.thread.join().unwrap(),
            0,
            "읽기가 끝난 뒤에는 교체된 항목을 해제해야 합니다"
        );
    });
}

#[test]
fn a_table_frees_all_that_it_held() {
    let before = test_alloc::held();
    let table = Table::new(64, 4, ENTRY_ALLOWANCE);
    for index in 0..200 {
        put(&table, index % 90, 1);
        if index == 120 {
            table.clear();
        }
    }
    let empty = Table::new(64, 4, ENTRY_ALLOWANCE);
    drop((table, empty));
    assert_eq!(test_alloc::held(), before);
}

#[test]
fn reads_racing_writes_see_only_their_own_keys() {
    const KEYS: usize = 256;
    // Miri runs thousands of times slower; a few hundred steps still interleave.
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
                    if let Some(lifetime) = lifetime(table, index) {
                        assert_eq!(
                            lifetime as usize % KEYS,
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
                        put(table, index, (index + KEYS * (step % 200)) as u32);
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

#[test]
fn ended_entries_leave_as_new_ones_come() {
    const LIVE: usize = if cfg!(miri) { 100 } else { 2_000 };
    let rates: &[usize] = if cfg!(miri) { &[1] } else { &[1, 4, 32] };
    for &a_second in rates {
        let table = Table::new(1 << 20, 1, ENTRY_ALLOWANCE);
        let start = Uptime::now();
        let held = LIVE + 2 * Tick::SECS as usize * a_second;
        let stored = held * 5;
        let mut most = 0;
        for index in 0..stored {
            let key = key(index);
            let key = table.hashed(key.as_slice());
            let secs = (index / a_second) as u32;
            let ends = secs + LIVE.div_ceil(a_second) as u32;
            let left = |entry: &Entry| u64::from(entry.lifetime_secs().saturating_sub(secs));
            let now = start + Duration::from_secs(secs.into());
            let kept = table.put(key, now, |_| answer(key, index, ends), left);
            kept.unwrap();
            most = most.max(table.len());
        }
        let most_cells = 4 * most;
        let stores_a_turn = most_cells / Cells::MOST_AN_ENTRY;
        assert!(
            (LIVE..=held + stores_a_turn).contains(&most),
            "{a_second}: {most}"
        );
        let found = (0..stored).filter(|index| lifetime(&table, *index).is_some());
        assert_eq!(found.count(), table.len());
    }
}

struct Aging {
    table: Table,
    start: Uptime,
    secs: std::cell::Cell<u64>,
    reads: std::cell::Cell<usize>,
}

impl Aging {
    fn new() -> Self {
        Self {
            table: Table::new(1 << 10, 1, ENTRY_ALLOWANCE),
            start: Uptime::now(),
            secs: Default::default(),
            reads: Default::default(),
        }
    }

    fn now(&self) -> Uptime {
        self.start + Duration::from_secs(self.secs.get())
    }

    fn left(&self, entry: &Entry) -> u64 {
        self.reads.set(self.reads.get() + 1);
        u64::from(entry.lifetime_secs()).saturating_sub(self.secs.get())
    }

    fn put(&self, index: usize, secs: u64) {
        let key = key(index);
        let key = self.table.hashed(key.as_slice());
        let ends = (self.secs.get() + secs) as u32;
        let made = |_: Option<&Entry>| answer(key, index, ends);
        let kept = self
            .table
            .put(key, self.now(), made, |entry| self.left(entry));
        kept.unwrap();
    }

    fn see_every_cell_once_in(&self, secs: u64) {
        let (began, cells) = (self.secs.get(), self.table.cells());
        let mut seen = 0;
        while seen < cells {
            self.secs.set(began + secs * seen as u64 / cells as u64);
            let now = Tick::of(self.now());
            self.table
                .write(0, |shard| shard.drop_ended(now, |entry| self.left(entry)));
            seen += Cells::MOST_AN_ENTRY;
        }
        self.secs.set(began + secs);
    }
}

#[test]
fn ended_entries_are_gone_after_a_store_for_every_eight_cells() {
    const ENDED: usize = 100;
    const LASTING: usize = 100;
    let aging = Aging::new();
    for index in 0..ENDED + LASTING {
        aging.put(index, if index < ENDED { 1 } else { 1 << 30 });
    }
    assert_eq!(aging.table.len(), ENDED + LASTING);
    aging.secs.set(2 * Tick::SECS);
    for _ in 0..aging.table.cells() / Cells::MOST_AN_ENTRY {
        aging.put(ENDED, 1 << 30);
    }
    assert_eq!(aging.table.len(), LASTING);
}

#[test]
fn an_entry_is_gone_after_a_turn_that_begins_a_tick_past_its_end() {
    const TURNS: usize = if cfg!(miri) { 4 } else { 400 };
    // Slow turns say nothing exact of entries that a removal moves back over the sweep.
    for (ticks, lasting, others, removed) in [(1, 0, 200, 8), (2, 0, 200, 8), (5, 100, 20, 0)] {
        let mut rng = onetdns_core::fuzz::Rng::new(ticks);
        let aging = Aging::new();
        for index in others..others + lasting {
            aging.put(index, 1 << 30);
        }
        for turn in 0..TURNS {
            for _ in 0..removed {
                let key = key(rng.below(others));
                let key = aging.table.hashed(key.as_slice());
                aging.table.remove_if(key, |_| true);
            }
            let busy = turn / 16 % 2 == 0;
            for _ in 0..rng.below(if busy { 60 } else { 3 }) {
                let secs = rng.below(8 * Tick::SECS as usize) as u64;
                aging.put(rng.below(others), secs);
            }
            let began = aging.secs.get();
            aging.see_every_cell_once_in(ticks * Tick::SECS);
            for ends in aging.table.each(Entry::lifetime_secs).concat() {
                assert!(
                    u64::from(ends) + Tick::SECS > began,
                    "{ticks} {turn}: {ends} {began}"
                );
            }
        }
    }
}

#[test]
fn an_entry_that_lasts_is_read_once_in_four_ticks() {
    const HELD: usize = 40;
    let aging = Aging::new();
    for index in 0..HELD {
        aging.put(index, 1 << 30);
    }
    let reads_in_eight_ticks = || {
        let before = aging.reads.get();
        for _ in 0..8 {
            aging.see_every_cell_once_in(Tick::SECS);
        }
        aging.reads.get() - before
    };
    reads_in_eight_ticks();
    assert_eq!(reads_in_eight_ticks(), 2 * HELD);
}

#[test]
fn an_entry_that_still_holds_is_never_cleared_out() {
    let table = Table::new(1 << 10, 1, ENTRY_ALLOWANCE);
    let start = Uptime::now();
    for index in 0..512 {
        let key = key(index);
        let key = table.hashed(key.as_slice());
        let lasting = |entry: &Entry| u64::from(entry.lifetime_secs() - 1);
        let lifetime = 1 + (index % 2) as u32;
        let now = start + Duration::from_secs(index as u64 * Tick::SECS);
        table.put(key, now, |_| answer(key, index, lifetime), lasting);
    }
    for index in (1..512).step_by(2) {
        assert_eq!(lifetime(&table, index), Some(2), "{index}");
    }
    assert!(table.len() < 512);
}

#[test]
fn an_empty_table_is_built_once() {
    let table = Table::new(1 << 10, 1, ENTRY_ALLOWANCE);
    let rebuilt = table.write(0, |shard| {
        shard.fit();
        shard.state.retired.cells.len()
    });
    assert_eq!((rebuilt, table.cells()), (0, Cells::MIN));
}

#[test]
fn no_entry_weighs_less_than_the_least_one() {
    let root = query(".");
    let key = NormalizedRequestKey::from_request(&root)
        .unwrap()
        .into_owned();
    let table = Table::new(1, 1, ENTRY_ALLOWANCE);
    let key = table.hashed(key.as_slice());
    let bare = entry(key, &[0; HEADER_LEN], 1).unwrap();
    let least = bare.footprint() + Cells::BYTES_AN_ENTRY;
    assert!(
        (Table::LEAST_ENTRY..Table::LEAST_ENTRY + 8).contains(&least),
        "{least}"
    );
}

#[test]
fn small_answers_fill_a_table_sized_in_bytes_and_go_no_further() {
    let bytes = 1 << if cfg!(miri) { 14 } else { 20 };
    let entries = bytes / Table::LEAST_SLOT;
    let mut weights = Vec::new();
    let held = test_alloc::kept_blocks(|| {
        let table = Table::new(entries, 1, Table::LEAST_ENTRY);
        for index in 0..2 * entries {
            put(&table, index, 1);
        }
        let weight = |bytes: usize| (bytes + Cells::BYTES_AN_ENTRY).next_multiple_of(UNIT);
        weights.extend(table.charged().concat().into_iter().map(weight));
        table
    });
    assert!(held <= bytes, "{held}");
    let budget = entries * Table::LEAST_ENTRY / UNIT * UNIT;
    let charged: usize = weights.iter().sum();
    let one_more = charged + weights.iter().max().unwrap();
    assert!(charged <= budget && one_more > budget, "{charged}");
}

#[test]
fn a_table_gives_back_entries_and_cells_when_its_claim_shrinks() {
    use onetdns_core::memory::{Budget, Leftover, Share};
    const ENTRIES: usize = if cfg!(miri) { 256 } else { 4_096 };
    let entry = {
        let table = Table::new(1, 1, ENTRY_ALLOWANCE);
        put(&table, 1, 1);
        table.charged()[0][0] + Cells::MOST_AN_ENTRY * size_of::<usize>()
    };
    let budget = Arc::new(Budget::firm(ENTRIES * entry));
    let table = Table::new(ENTRIES, 1, entry.next_multiple_of(64));
    table.claim(&Leftover::of(budget.clone()).claim(ENTRIES * entry));
    let settings = Share::new(budget);
    let mut next = 0;
    let mut fill = || {
        for _ in 0..ENTRIES {
            next += 1;
            put(&table, next % (2 * ENTRIES), 1);
            assert!(table.cells() <= Cells::MOST_AN_ENTRY * table.len().max(1));
        }
        table.len()
    };
    let whole = fill();
    assert!(whole > ENTRIES * 9 / 10, "{whole}");
    let mut left_of = |sixteenths: usize| {
        let taken = ENTRIES * entry / 16 * (16 - sixteenths);
        assert!(settings.resize(settings.held(), taken));
        fill()
    };
    let left = left_of(1);
    assert!((1..=ENTRIES / 16).contains(&left), "{left}");
    assert_eq!(left_of(0), 0);
    assert_eq!(left_of(16), whole);
}
