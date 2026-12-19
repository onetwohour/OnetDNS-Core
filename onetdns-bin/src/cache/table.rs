//! The response cache's entries. A read finds its entry without a lock and writes only its own
//! thread's memory; a writer locks one shard, and frees what it unlinked once every read that might
//! still see it has ended (`Readers::wait`).

use std::borrow::Borrow;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};
use std::ops::Deref;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, PoisonError};

use onetdns_core::{BoundedMap, MutexExt, Readers, Reading};

use super::entry::Entry;
use super::key::CacheKey;
use super::store::slot_bytes;

pub(super) struct Table {
    shards: Box<[Shard]>,
    readers: Readers,
    /// SipHash, shared with the shards' orders: one hash picks the shard and finds the key.
    hasher: RandomState,
    mask: usize,
}

struct Shard {
    /// Replaced whole when it grows or is cleared.
    cells: AtomicPtr<Cells>,
    state: Mutex<State>,
}

struct State {
    /// The eviction order and weights of the slots the cells hold. It owns those slots.
    order: BoundedMap<SlotRef, ()>,
    retired: Retired,
    /// Retired memory is freed once it weighs a tenth of the shard's budget, the most one entry may
    /// weigh (the small queue's share), so what waits to be freed never weighs more than two such
    /// entries.
    retired_cap: usize,
}

/// Linear probing from the low bits of a key's digest, never more than half full. A cell is null
/// or holds a live slot. Removal shifts the rest of the run back instead of leaving a marker, so a
/// read racing it may miss a key that is there, which only sends the query down the uncached path.
struct Cells(Box<[AtomicPtr<Slot>]>);

/// What a cell points to. Nothing in it changes once a cell holds it, except `used`.
struct Slot {
    key: CacheKey,
    entry: Entry,
    /// The low half of the key's hash, as the order's map keys it: where the probe starts, and a
    /// check before comparing keys.
    digest: u32,
    /// Set by reads, which the order does not see, so eviction gives the entry another round.
    /// Written only while unset, so hits on a hot entry leave its cache line shared.
    used: AtomicBool,
}

/// The order's handle on a live slot. It compares and hashes as the slot's key, so the order finds
/// it by key bytes. It owns nothing: a slot that leaves the order is retired, not dropped.
struct SlotRef(NonNull<Slot>);

/// Slots and cell tables unlinked under a shard's lock, which reads that began before the
/// unlinking may still use.
#[derive(Default)]
struct Retired {
    slots: Vec<NonNull<Slot>>,
    cells: Vec<NonNull<Cells>>,
    bytes: usize,
}

/// An entry a read found, readable until this drops.
pub(super) struct Found<'r, T: ?Sized> {
    value: &'r T,
    _reading: Reading<'r>,
}

/// Changes to the entry of one key, under its shard's lock.
pub(super) struct Writer<'a> {
    cells: &'a AtomicPtr<Cells>,
    state: &'a mut State,
    digest: u32,
    key: &'a [u8],
}

// SAFETY: the handle only reads the slot, which reads on other threads share and any thread may
// free; the bound checks that a slot allows both.
unsafe impl Send for SlotRef where Slot: Send + Sync {}

// SAFETY: as for `SlotRef`; a `Cells` holds only atomics.
unsafe impl Send for Retired where Slot: Send + Sync {}

impl Table {
    /// `capacity` entries, each charged against `allowance` bytes on average, in about `shards`
    /// shards: a power of two, and no more than there are entries.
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
        let hasher = RandomState::new();
        let shards = (0..count)
            .map(|index| {
                let cap = base + usize::from(index < remainder);
                Shard::new(cap, cap.saturating_mul(allowance), hasher.clone())
            })
            .collect();
        Self {
            shards,
            readers: Readers::new(),
            hasher,
            mask: count - 1,
        }
    }

    /// The high half of the hash picks the shard; the low half places the key within it.
    fn place(&self, key: &[u8]) -> (&Shard, u32) {
        let hash = self.hasher.hash_one(key);
        (&self.shards[(hash >> 32) as usize & self.mask], hash as u32)
    }

    /// The entry for `key`, counting a use.
    pub(super) fn find(&self, key: &[u8]) -> Option<Found<'_, Entry>> {
        let (shard, digest) = self.place(key);
        let reading = self.readers.enter();
        // SAFETY: tables and slots are freed only after a wait that began once they were unlinked,
        // and `reading` holds this read's slot until the `Found` drops.
        let slot = unsafe { (*shard.cells.load(Ordering::Acquire)).find(digest, key) }?;
        slot.mark_used();
        Some(Found {
            value: &slot.entry,
            _reading: reading,
        })
    }

    /// Runs `write` under the lock of `key`'s shard, then frees what the shard retired if enough
    /// has piled up. Freeing waits for every read, so this thread must hold no `Found`.
    pub(super) fn write<R>(&self, key: &[u8], write: impl FnOnce(&mut Writer<'_>) -> R) -> R {
        let (shard, digest) = self.place(key);
        let (result, retired) = {
            let mut state = shard.state.lock_recover();
            let result = write(&mut Writer {
                cells: &shard.cells,
                state: &mut state,
                digest,
                key,
            });
            // A wait locks every reader slot, so it frees at least as many retired slots.
            let due = state.retired.slots.len() >= self.readers.slots()
                || state.retired.bytes >= state.retired_cap;
            (result, due.then(|| std::mem::take(&mut state.retired)))
        };
        if let Some(retired) = retired {
            self.readers.wait();
            // SAFETY: all of it was unlinked under the shard's lock before the wait began.
            unsafe { retired.free() };
        }
        result
    }

    /// Returns how many entries it removed.
    pub(super) fn clear(&self) -> usize {
        let mut retired = Retired::default();
        let mut removed = 0;
        for shard in &*self.shards {
            let mut state = shard.state.lock_recover();
            let old = shard
                .cells
                .swap(Box::into_raw(Cells::new(Cells::MIN)), Ordering::Release);
            retired.push_cells(old);
            let slots: Vec<_> = state.order.iter().map(|(slot, ())| slot.0).collect();
            state.order.clear();
            removed += slots.len();
            for slot in slots {
                retired.push_slot(SlotRef(slot));
            }
            retired.append(std::mem::take(&mut state.retired));
        }
        self.readers.wait();
        // SAFETY: all of it was unlinked under its shard's lock before the wait began.
        unsafe { retired.free() };
        removed
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.state.lock_recover().order.len())
            .sum()
    }

    #[cfg(test)]
    pub(super) fn shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Every entry with the bytes it was charged, shard by shard.
    #[cfg(test)]
    pub(super) fn charged(&self) -> Vec<Vec<usize>> {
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

impl Shard {
    fn new(cap: usize, budget: usize, hasher: RandomState) -> Self {
        Self {
            cells: AtomicPtr::new(Box::into_raw(Cells::new(Cells::MIN))),
            state: Mutex::new(State {
                order: BoundedMap::weighted(cap, budget, hasher),
                retired: Retired::default(),
                retired_cap: budget / 10,
            }),
        }
    }
}

impl Drop for Shard {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        let mut retired = std::mem::take(&mut state.retired);
        retired
            .slots
            .extend(state.order.iter().map(|(slot, ())| slot.0));
        state.order.clear();
        retired.push_cells(*self.cells.get_mut());
        // SAFETY: dropping takes the shard exclusively, so no read is in progress.
        unsafe { retired.free() };
    }
}

impl Cells {
    /// The fewest cells that hold one slot at half load.
    const MIN: usize = 2;

    fn new(len: usize) -> Box<Self> {
        Box::new(Self(
            (0..len).map(|_| AtomicPtr::new(ptr::null_mut())).collect(),
        ))
    }

    fn mask(&self) -> usize {
        self.0.len() - 1
    }

    /// # Safety
    ///
    /// Every slot the table holds must stay allocated while the result is used: the caller holds a
    /// read of the readers this table's writers wait for, or the shard's lock.
    unsafe fn find(&self, digest: u32, key: &[u8]) -> Option<&Slot> {
        let mask = self.mask();
        let mut index = digest as usize & mask;
        // A run never covers a half-empty table; the bound only stops a read that writers keep
        // shifting ahead of.
        for _ in 0..self.0.len() {
            // SAFETY: as the caller promises.
            let slot = unsafe { self.0[index].load(Ordering::Acquire).as_ref() }?;
            if slot.digest == digest && slot.key.as_slice() == key {
                return Some(slot);
            }
            index = (index + 1) & mask;
        }
        None
    }

    /// # Safety
    ///
    /// The caller holds the shard's lock, so every slot the table holds is allocated.
    unsafe fn position(&self, slot: NonNull<Slot>) -> Option<usize> {
        let mask = self.mask();
        // SAFETY: as the caller promises.
        let mut index = unsafe { slot.as_ref() }.digest as usize & mask;
        loop {
            let held = self.0[index].load(Ordering::Relaxed);
            if held.is_null() {
                return None;
            }
            if held == slot.as_ptr() {
                return Some(index);
            }
            index = (index + 1) & mask;
        }
    }

    /// # Safety
    ///
    /// As for `position`, and the table has an empty cell.
    unsafe fn insert(&self, slot: NonNull<Slot>) {
        let mask = self.mask();
        // SAFETY: as the caller promises.
        let mut index = unsafe { slot.as_ref() }.digest as usize & mask;
        while !self.0[index].load(Ordering::Relaxed).is_null() {
            index = (index + 1) & mask;
        }
        self.0[index].store(slot.as_ptr(), Ordering::Release);
    }

    /// Puts `new` in the cell holding `old`; false if no cell holds it.
    ///
    /// # Safety
    ///
    /// As for `position`.
    unsafe fn replace(&self, old: NonNull<Slot>, new: NonNull<Slot>) -> bool {
        // SAFETY: as the caller promises.
        let Some(at) = (unsafe { self.position(old) }) else {
            return false;
        };
        self.0[at].store(new.as_ptr(), Ordering::Release);
        true
    }

    /// Empties the cell holding `slot`, moving the rest of its run back so no read stops short of
    /// them.
    ///
    /// # Safety
    ///
    /// As for `position`.
    unsafe fn unlink(&self, slot: NonNull<Slot>) {
        // SAFETY: as the caller promises.
        let Some(mut hole) = (unsafe { self.position(slot) }) else {
            return;
        };
        let mask = self.mask();
        let mut next = (hole + 1) & mask;
        loop {
            let held = self.0[next].load(Ordering::Relaxed);
            let Some(candidate) = NonNull::new(held) else {
                break;
            };
            // SAFETY: as the caller promises.
            let home = unsafe { candidate.as_ref() }.digest as usize & mask;
            // It may fill the hole when the hole lies between its home and its cell.
            if next.wrapping_sub(home) & mask >= next.wrapping_sub(hole) & mask {
                self.0[hole].store(held, Ordering::Release);
                hole = next;
            }
            next = (next + 1) & mask;
        }
        self.0[hole].store(ptr::null_mut(), Ordering::Release);
    }
}

impl Slot {
    fn mark_used(&self) {
        if !self.used.load(Ordering::Relaxed) {
            self.used.store(true, Ordering::Relaxed);
        }
    }

    /// A read racing this may lose its mark, which costs the entry one round at most.
    fn take_used(&self) -> bool {
        let used = self.used.load(Ordering::Relaxed);
        if used {
            self.used.store(false, Ordering::Relaxed);
        }
        used
    }
}

impl SlotRef {
    fn new(slot: Slot) -> Self {
        Self(NonNull::from(Box::leak(Box::new(slot))))
    }

    fn slot(&self) -> &Slot {
        // SAFETY: a slot is freed only after it left the order, and then through `Retired`.
        unsafe { self.0.as_ref() }
    }
}

impl Hash for SlotRef {
    /// Must hash like `[u8]` for the `Borrow` lookups to find it.
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.slot().key.as_slice().hash(state);
    }
}

impl PartialEq for SlotRef {
    fn eq(&self, other: &Self) -> bool {
        self.slot().key == other.slot().key
    }
}

impl Eq for SlotRef {}

impl Borrow<[u8]> for SlotRef {
    fn borrow(&self) -> &[u8] {
        self.slot().key.as_slice()
    }
}

impl Retired {
    fn push_slot(&mut self, slot: SlotRef) {
        let held = slot.slot();
        self.bytes += std::mem::size_of::<Slot>() + slot_bytes(held.key.as_slice(), &held.entry);
        self.slots.push(slot.0);
    }

    fn push_cells(&mut self, cells: *mut Cells) {
        let cells = NonNull::new(cells).expect("A shard always has a cell table");
        // SAFETY: a table unlinked under the lock stays allocated until it is freed from here.
        self.bytes += std::mem::size_of_val(&*unsafe { cells.as_ref() }.0);
        self.cells.push(cells);
    }

    fn append(&mut self, mut other: Self) {
        self.slots.append(&mut other.slots);
        self.cells.append(&mut other.cells);
        self.bytes += other.bytes;
    }

    /// # Safety
    ///
    /// No read can reach any of it: every read that began before it was unlinked has ended, or the
    /// caller holds its shard exclusively.
    unsafe fn free(self) {
        for slot in self.slots {
            // SAFETY: from `SlotRef::new`, and as the caller promises.
            drop(unsafe { Box::from_raw(slot.as_ptr()) });
        }
        for cells in self.cells {
            // SAFETY: from `Box::into_raw`, and as the caller promises.
            drop(unsafe { Box::from_raw(cells.as_ptr()) });
        }
    }
}

impl<T: ?Sized> Deref for Found<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.value
    }
}

impl<'r, T: ?Sized> Found<'r, T> {
    /// Narrows the read to a part of the value. `part` works for any lifetime, so it cannot keep
    /// what it is shown past the read.
    pub(super) fn filter_map<U: ?Sized>(
        self,
        part: impl for<'x> FnOnce(&'x T) -> Option<&'x U>,
    ) -> Option<Found<'r, U>> {
        let Found { value, _reading } = self;
        Some(Found {
            value: part(value)?,
            _reading,
        })
    }
}

impl Writer<'_> {
    fn cells(&self) -> &Cells {
        // SAFETY: only writers replace the table, under the lock this writer holds.
        unsafe { &*self.cells.load(Ordering::Relaxed) }
    }

    fn slot(&self) -> Option<&Slot> {
        // SAFETY: a slot the table holds is live, and the lock keeps it so.
        unsafe { self.cells().find(self.digest, self.key) }
    }

    /// Counts no use.
    pub(super) fn peek(&self) -> Option<&Entry> {
        self.slot().map(|slot| &slot.entry)
    }

    /// Counts a use, as a read does.
    pub(super) fn get(&self) -> Option<&Entry> {
        let slot = self.slot()?;
        slot.mark_used();
        Some(&slot.entry)
    }

    /// Stores `entry`, charged `bytes`, in place of what the key held. `key` is the key of this
    /// write.
    pub(super) fn put(&mut self, key: CacheKey, entry: Entry, bytes: usize) {
        debug_assert_eq!(key.as_slice(), self.key, "A write stores only its own key");
        let digest = self.digest;
        let new = SlotRef::new(Slot {
            key,
            entry,
            digest,
            used: AtomicBool::new(false),
        });
        let fresh = new.0;
        let (cells, key) = (self.cells, self.key);
        let State { order, retired, .. } = &mut *self.state;
        // Once a cell holds the new slot, reads may use it, so it is retired rather than freed.
        let mut published = false;
        let mut dropped = false;
        order.put_weighted_with(
            new,
            (),
            bytes,
            |held, ()| held.slot().take_used(),
            |gone, ()| {
                // SAFETY: as in `cells`.
                let cells = unsafe { &*cells.load(Ordering::Relaxed) };
                if gone.0 == fresh {
                    dropped = true;
                    if published {
                        // SAFETY: the lock this writer holds.
                        unsafe { cells.unlink(gone.0) };
                    }
                } else if gone.slot().key.as_slice() == key {
                    // The pair this write overwrites: the new slot takes its cell, so no read
                    // misses the key meanwhile.
                    // SAFETY: the lock this writer holds.
                    published = unsafe { cells.replace(gone.0, fresh) };
                } else {
                    // SAFETY: the lock this writer holds.
                    unsafe { cells.unlink(gone.0) };
                }
                retired.push_slot(gone);
            },
        );
        if !dropped && !published {
            self.insert(fresh);
        }
    }

    /// Removes the entry if `remove`, shown it, says so.
    pub(super) fn remove_if(&mut self, remove: impl FnOnce(&Entry) -> bool) {
        let Some(slot) = self.slot() else {
            return;
        };
        if !remove(&slot.entry) {
            return;
        }
        let slot = NonNull::from(slot);
        // SAFETY: the lock this writer holds.
        unsafe { self.cells().unlink(slot) };
        self.state.order.pop(self.key);
        self.state.retired.push_slot(SlotRef(slot));
    }

    /// Stores what `replace`, shown the current entry, returns with the bytes it holds, and counts
    /// a use; returns whether it did.
    pub(super) fn replace(
        &mut self,
        replace: impl FnOnce(&Entry) -> Option<(Entry, usize)>,
    ) -> bool {
        let Some(slot) = self.slot() else {
            return false;
        };
        let Some((entry, bytes)) = replace(&slot.entry) else {
            return false;
        };
        let key = slot.key.clone();
        self.put(key, entry, bytes);
        true
    }

    /// Grows the table first if the slot would leave it more than half full.
    fn insert(&mut self, slot: NonNull<Slot>) {
        let live = self.state.order.len();
        if live > self.cells().0.len() / 2 {
            let old = self.cells.load(Ordering::Relaxed);
            let grown = Cells::new((live * 2).next_power_of_two());
            for cell in &*self.cells().0 {
                if let Some(held) = NonNull::new(cell.load(Ordering::Relaxed)) {
                    // SAFETY: the lock this writer holds, and `grown` is at most half full.
                    unsafe { grown.insert(held) };
                }
            }
            self.cells.store(Box::into_raw(grown), Ordering::Release);
            self.state.retired.push_cells(old);
        }
        // SAFETY: the lock this writer holds, and the table is at most half full.
        unsafe { self.cells().insert(slot) };
    }
}

#[cfg(test)]
mod tests;
