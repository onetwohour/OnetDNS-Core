mod cell;

use std::borrow::Borrow;
use std::collections::hash_map::RandomState;
use std::ops::Deref;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use onetdns_core::memory::Claim;
use onetdns_core::order::{Digest, Order, Place, Places};
use onetdns_core::{Hashed, MutexExt, Readers, Reading, Uptime};
use onetdns_proto::wire::HEADER_LEN;

use super::entry::{Entry, EntryRef, Head};
use super::key::KeyRef;
use crate::outcome::Ticket;
use cell::{Cell, Tick};

pub(super) struct Table {
    shards: Box<[Shard]>,
    readers: Readers,
    hasher: RandomState,
    mask: usize,
}

struct Shard {
    cells: AtomicPtr<Cells>,
    state: Mutex<State>,
}

struct State {
    order: Order<EntryRef>,
    next_id: u32,
    sweep: Sweep,
    retired: Retired,
}

#[derive(Clone, Copy)]
struct Sweep {
    next: usize,
    turn_began: Tick,
    last_turn_began: Tick,
}

struct Cells(Box<[Cell]>);

struct Links;

#[derive(Default)]
struct Retired {
    first: Option<EntryRef>,
    queues: [Option<EntryRef>; 2],
    count: usize,
    cells: Vec<NonNull<Cells>>,
    bytes: usize,
}

pub(super) struct Found<'r> {
    entry: &'r Entry,
    _reading: Reading<'r>,
}

struct Writer<'a> {
    cells: &'a AtomicPtr<Cells>,
    state: &'a mut State,
}

// SAFETY: as for `EntryRef`; a `Cells` holds only atomics.
unsafe impl Send for Retired where EntryRef: Send {}

impl Table {
    pub(super) const LEAST_ENTRY: usize = size_of::<Head>() + HEADER_LEN + Cells::BYTES_AN_ENTRY;

    pub(super) const LEAST_SLOT: usize = Self::LEAST_ENTRY + Order::<EntryRef>::GHOST_BYTES;

    pub(super) fn new(capacity: usize, shards: usize, allowance: usize) -> Self {
        let capacity = capacity.max(1);
        let requested = shards.clamp(1, capacity);
        let max_power = 1usize << (usize::BITS - 1 - capacity.leading_zeros());
        let count = requested
            .checked_next_power_of_two()
            .unwrap_or(max_power)
            .min(max_power);
        let base = capacity / count;
        let remainder = capacity % count;
        let shards = (0..count)
            .map(|index| {
                let cap = base + usize::from(index < remainder);
                Shard::new(cap, cap.saturating_mul(allowance))
            })
            .collect();
        Self {
            shards,
            readers: Readers::new(),
            hasher: RandomState::new(),
            mask: count - 1,
        }
    }

    pub(super) fn claim(&self, claim: &Arc<Claim>) {
        for shard in &*self.shards {
            shard.state.lock_recover().order.claim(claim.clone());
        }
    }

    pub(super) fn hashed<K: Borrow<[u8]>>(&self, key: K) -> Hashed<K> {
        Hashed::by_bytes(&self.hasher, key)
    }

    fn shard(&self, hash: u64) -> &Shard {
        &self.shards[(hash >> 32) as usize & self.mask]
    }

    fn seek(&self, hash: u64, is_it: impl Fn(&Entry) -> bool) -> Option<Found<'_>> {
        let shard = self.shard(hash);
        let reading = self.readers.enter();
        // SAFETY: `reading` keeps the cells and this entry allocated until the `Found` drops.
        let entry = unsafe {
            let cells = &*shard.cells.load(Ordering::Acquire);
            cells.find(hash as Digest, is_it)?.get()
        };
        Some(Found {
            entry,
            _reading: reading,
        })
    }

    pub(super) fn find(&self, key: KeyRef<'_>) -> Option<Found<'_>> {
        let found = self.seek(key.hash_value(), |entry| entry.is_for(key.key()))?;
        found.marks().mark_used();
        Some(found)
    }

    pub(super) fn find_again(&self, ticket: Ticket) -> Option<Found<'_>> {
        self.seek(ticket.hash, |entry| entry.id() == ticket.id)
    }

    /// Freeing waits for every read, so this thread must hold no `Found`.
    fn write<R>(&self, hash: u64, write: impl FnOnce(&mut Writer<'_>) -> R) -> R {
        let shard = self.shard(hash);
        let (result, retired) = {
            let mut state = shard.state.lock_recover();
            let result = write(&mut Writer {
                cells: &shard.cells,
                state: &mut state,
            });
            let due = state.retired.count >= self.readers.slots()
                || state.retired.bytes >= state.order.limit() / 10;
            (result, due.then(|| std::mem::take(&mut state.retired)))
        };
        if let Some(retired) = retired {
            self.readers.wait();
            // SAFETY: all of it was unlinked under the shard's lock before the wait began.
            unsafe { retired.free() };
        }
        result
    }

    pub(super) fn put(
        &self,
        key: KeyRef<'_>,
        now: Uptime,
        make: impl FnOnce(Option<&Entry>) -> Option<Box<Entry>>,
        secs_of_use: impl Fn(&Entry) -> u64,
    ) -> Option<Ticket> {
        self.write(key.hash_value(), |shard| {
            let old = shard.find(key);
            // SAFETY: this writer holds the lock, so the entry is not retired meanwhile.
            let entry = make(old.map(|old| unsafe { old.get() }))?;
            Some(Ticket {
                hash: key.hash_value(),
                id: shard.put(old, entry, Tick::of(now), secs_of_use)?,
                age: 0,
            })
        })
    }

    pub(super) fn remove_if(&self, key: KeyRef<'_>, remove: impl FnOnce(&Entry) -> bool) {
        self.write(key.hash_value(), |shard| {
            // SAFETY: as in `put`.
            let gone = shard.find(key).filter(|at| remove(unsafe { at.get() }));
            if let Some(gone) = gone {
                shard.state.order.remove(&mut Links, gone);
                shard.retire(gone);
            }
        });
    }

    pub(super) fn clear(&self) -> usize {
        let mut gone = Vec::with_capacity(self.shards.len());
        let mut removed = 0;
        for shard in &*self.shards {
            let mut state = shard.state.lock_recover();
            let old = shard
                .cells
                .swap(Box::into_raw(Cells::new(Cells::MIN)), Ordering::Release);
            removed += state.order.len();
            gone.push(state.empty(old));
        }
        self.readers.wait();
        for retired in gone {
            // SAFETY: all of it was unlinked under its shard's lock before the wait began.
            unsafe { retired.free() };
        }
        removed
    }
}

impl Shard {
    fn new(cap: usize, budget: usize) -> Self {
        Self {
            cells: AtomicPtr::new(Box::into_raw(Cells::new(Cells::MIN))),
            state: Mutex::new(State {
                order: Order::weighted(cap, budget),
                next_id: 0,
                sweep: Sweep {
                    next: 0,
                    turn_began: Tick::START,
                    last_turn_began: Tick::START,
                },
                retired: Retired::default(),
            }),
        }
    }
}

impl Drop for Shard {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        let retired = state.empty(*self.cells.get_mut());
        // SAFETY: dropping takes the shard exclusively, so no read is in progress.
        unsafe { retired.free() };
    }
}

impl State {
    fn empty(&mut self, cells: *mut Cells) -> Retired {
        let mut retired = std::mem::take(&mut self.retired);
        retired.queues = self.order.clear();
        retired.push_cells(cells);
        retired
    }
}

impl Places<EntryRef> for Links {
    fn place(&mut self, at: EntryRef) -> &mut Place<EntryRef> {
        // SAFETY: only entries of a shard whose lock is held are linked, and they are live.
        unsafe { at.place() }
    }

    fn digest(&self, at: EntryRef) -> Digest {
        // SAFETY: as in `place`.
        unsafe { at.get() }.digest()
    }
}

impl Cells {
    const MIN: usize = Self::MOST_AN_ENTRY;

    const MOST_AN_ENTRY: usize = 8;

    const BYTES_AN_ENTRY: usize = Self::MOST_AN_ENTRY * size_of::<Cell>();

    fn new(len: usize) -> Box<Self> {
        Box::new(Self((0..len).map(|_| Cell::empty()).collect()))
    }

    fn mask(&self) -> usize {
        self.0.len() - 1
    }

    /// Safety: The caller holds a read that this table's writers wait for, or the shard's lock.
    unsafe fn find(&self, digest: Digest, is_it: impl Fn(&Entry) -> bool) -> Option<EntryRef> {
        let mask = self.mask();
        let mut index = digest as usize & mask;
        // Bounds only a read that writers keep shifting ahead of.
        for _ in 0..self.0.len() {
            let at = self.0[index].entry(Ordering::Acquire)?;
            // SAFETY: as the caller promises.
            let entry = unsafe { at.get() };
            if entry.digest() == digest && is_it(entry) {
                return Some(at);
            }
            index = (index + 1) & mask;
        }
        None
    }

    /// Safety: The caller holds the shard's lock, so every entry the table holds is allocated.
    unsafe fn position(&self, entry: EntryRef) -> Option<usize> {
        let mask = self.mask();
        // SAFETY: as the caller promises.
        let mut index = unsafe { entry.get() }.digest() as usize & mask;
        loop {
            if self.0[index].entry(Ordering::Relaxed)? == entry {
                return Some(index);
            }
            index = (index + 1) & mask;
        }
    }

    /// Safety: As for `position`, and the table has an empty cell.
    unsafe fn insert(&self, entry: EntryRef, check: Tick) {
        let mask = self.mask();
        // SAFETY: as the caller promises.
        let mut index = unsafe { entry.get() }.digest() as usize & mask;
        while self.0[index].entry(Ordering::Relaxed).is_some() {
            index = (index + 1) & mask;
        }
        self.0[index].set(entry, check);
    }

    /// Safety: As for `position`.
    unsafe fn replace(&self, old: EntryRef, new: EntryRef, check: Tick) {
        // SAFETY: as the caller promises.
        if let Some(at) = unsafe { self.position(old) } {
            self.0[at].set(new, check);
        }
    }

    /// Safety: As for `position`.
    unsafe fn unlink(&self, entry: EntryRef) {
        // SAFETY: as the caller promises.
        let Some(mut hole) = (unsafe { self.position(entry) }) else {
            return;
        };
        let mask = self.mask();
        let mut next = (hole + 1) & mask;
        while let Some(held) = self.0[next].entry(Ordering::Relaxed) {
            // SAFETY: as the caller promises.
            let home = unsafe { held.get() }.digest() as usize & mask;
            // It may fill the hole when the hole lies between its home and its cell.
            if next.wrapping_sub(home) & mask >= next.wrapping_sub(hole) & mask {
                self.0[hole].set(held, self.0[next].check());
                hole = next;
            }
            next = (next + 1) & mask;
        }
        self.0[hole].clear();
    }
}

impl Retired {
    fn push(&mut self, at: EntryRef) {
        // SAFETY: it left the order and the cells, and stays allocated until it is freed from here.
        self.bytes += unsafe { at.get() }.footprint();
        self.count += 1;
        Links.place(at).next = self.first.replace(at);
    }

    fn push_cells(&mut self, cells: *mut Cells) {
        let cells = NonNull::new(cells).expect("A shard always has a cell table");
        // SAFETY: a table unlinked under the lock stays allocated until it is freed from here.
        self.bytes += size_of_val(&*unsafe { cells.as_ref() }.0);
        self.cells.push(cells);
    }

    /// Safety: Every read that began before it was unlinked has ended.
    unsafe fn free(self) {
        for mut next in self.queues.into_iter().chain([self.first]) {
            while let Some(at) = next {
                next = Links.place(at).next;
                // SAFETY: as the caller promises.
                drop(unsafe { at.into_box() });
            }
        }
        for cells in self.cells {
            // SAFETY: from `Box::into_raw`, and as the caller promises.
            drop(unsafe { Box::from_raw(cells.as_ptr()) });
        }
    }
}

impl Deref for Found<'_> {
    type Target = Entry;

    fn deref(&self) -> &Entry {
        self.entry
    }
}

impl Found<'_> {
    pub(super) fn ticket(&self, key: KeyRef<'_>, age: u32) -> Ticket {
        Ticket {
            hash: key.hash_value(),
            id: self.id(),
            age,
        }
    }
}

impl<'a> Writer<'a> {
    fn cells(&self) -> &'a Cells {
        // SAFETY: only writers replace the table, and it is freed after the one that did ends.
        unsafe { &*self.cells.load(Ordering::Relaxed) }
    }

    fn find(&self, key: KeyRef<'_>) -> Option<EntryRef> {
        let digest = key.hash_value() as Digest;
        // SAFETY: the lock this writer holds.
        unsafe { self.cells().find(digest, |entry| entry.is_for(key.key())) }
    }

    fn put(
        &mut self,
        old: Option<EntryRef>,
        mut entry: Box<Entry>,
        now: Tick,
        secs_of_use: impl Fn(&Entry) -> u64,
    ) -> Option<u32> {
        let bytes = entry.footprint() + Cells::BYTES_AN_ENTRY;
        let Some(weight) = self.state.order.weigh(bytes) else {
            if let Some(old) = old {
                self.state.order.remove(&mut Links, old);
                self.retire(old);
            }
            self.settle();
            return None;
        };
        let id = self.state.next_id;
        self.state.next_id = id.wrapping_add(1);
        entry.set_id(id);
        let check = now.after(secs_of_use(&entry));
        let new = EntryRef::from(entry);
        if let Some(old) = old {
            self.state.order.succeed(&mut Links, old, new, weight);
            // SAFETY: the lock this writer holds.
            unsafe { self.cells().replace(old, new, check) };
            self.state.retired.push(old);
        } else {
            let main = self.state.order.recall(Links.digest(new));
            while !self.state.order.has_room(weight) && self.evict() {}
            self.state.order.push(&mut Links, new, weight, main);
            self.fit();
            // SAFETY: the lock this writer holds, and the table is at most half full.
            unsafe { self.cells().insert(new, check) };
        }
        self.drop_ended(now, secs_of_use);
        self.settle();
        Some(id)
    }

    /// Enough cells to check an entry for each one stored, however empty the table is.
    fn drop_ended(&mut self, now: Tick, secs_of_use: impl Fn(&Entry) -> u64) {
        let cells = self.cells();
        let sweep = &mut self.state.sweep;
        let from = sweep.next & cells.mask();
        if from == 0 {
            sweep.last_turn_began = sweep.turn_began;
            sweep.turn_began = now;
        }
        sweep.next = from + Cells::MOST_AN_ENTRY;
        let (line, since) = (&cells.0[from..sweep.next], sweep.last_turn_began);
        if !Cell::any_due(line, since, now) {
            return;
        }
        for cell in line {
            while let Some(held) = cell.due(since, now) {
                // SAFETY: the lock this writer holds.
                let left = secs_of_use(unsafe { held.get() });
                if left > 0 {
                    cell.set(held, now.after(left));
                    break;
                }
                self.state.order.remove(&mut Links, held);
                self.retire(held);
            }
        }
    }

    fn settle(&mut self) {
        while self.state.order.is_over() && self.evict() {}
        self.fit();
    }

    fn evict(&mut self) -> bool {
        // SAFETY: the lock this writer holds.
        let used = |_: &Links, at: EntryRef| unsafe { at.get() }.marks().take_used();
        let gone = self.state.order.evict(&mut Links, used);
        if let Some(gone) = gone {
            self.retire(gone);
        }
        gone.is_some()
    }

    fn retire(&mut self, gone: EntryRef) {
        // SAFETY: the lock this writer holds.
        unsafe { self.cells().unlink(gone) };
        self.state.retired.push(gone);
    }

    fn fit(&mut self) {
        let live = self.state.order.len();
        let len = self.cells().0.len();
        let sparse = live < len / Cells::MOST_AN_ENTRY && len > Cells::MIN;
        if live > len / 2 || sparse {
            let old = self.cells.load(Ordering::Relaxed);
            let fitted = Cells::new((live * 2).next_power_of_two().max(Cells::MIN));
            for cell in &*self.cells().0 {
                if let Some(held) = cell.entry(Ordering::Relaxed) {
                    // SAFETY: the lock this writer holds, and `fitted` is at most half full.
                    unsafe { fitted.insert(held, cell.check()) };
                }
            }
            self.cells.store(Box::into_raw(fitted), Ordering::Release);
            self.state.retired.push_cells(old);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/table.rs"]
mod tests;
