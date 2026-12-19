//! Shared snapshots replaced whole and atomically: the hot-reload path for state that is read
//! constantly and replaced rarely, such as blocklists, zones, and config.

use std::ops::Deref;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use crate::MutexExt;

/// The value is replaced under an RwLock, but readers do not take it: each thread loads through a
/// Mutex-guarded slot of its own holding a per-thread Arc of the current value, so a load writes
/// only that thread's cache lines. Cloning the shared Arc from every core would bounce its count between them.
/// A slot is used only while its generation is current, so once any thread has seen a new value,
/// no thread is served the old one. A snapshot taken stays valid after replacement.
///
/// Every lock path recovers from poisoning; if one request's panic made this state unreachable for
/// good, the server would stop.
pub struct SnapshotCell<T: ?Sized> {
    current: RwLock<Arc<T>>,
    /// Raised under the write lock with each replacement.
    generation: AtomicU64,
    slots: OnceLock<Box<[Slot<T>]>>,
}

/// Padded so two threads' slots never share a cache line.
#[repr(align(128))]
struct Slot<T: ?Sized>(Mutex<Option<(u64, Arc<Arc<T>>)>>);

/// A loaded value. Cloning or dropping it writes only the loading thread's count.
pub struct Snapshot<T: ?Sized>(Arc<Arc<T>>);

impl<T: ?Sized> Deref for Snapshot<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: ?Sized> Clone for Snapshot<T> {
    fn clone(&self) -> Self {
        Snapshot(Arc::clone(&self.0))
    }
}

impl<T: ?Sized> From<Arc<T>> for Snapshot<T> {
    fn from(value: Arc<T>) -> Self {
        Snapshot(Arc::new(value))
    }
}

impl<T: ?Sized> Snapshot<T> {
    /// The shared value, for keeping beyond this query or comparing identity.
    pub fn as_arc(&self) -> &Arc<T> {
        &self.0
    }
}

impl<T: ?Sized + std::fmt::Debug> std::fmt::Debug for Snapshot<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (**self).fmt(f)
    }
}

/// How many per-thread slots a holder keeps: four per core, so the threads besides the workers
/// rarely share one.
pub(crate) fn slot_count() -> usize {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    (threads * 4).next_power_of_two().min(256)
}

/// This thread's index among `len` slots, a power of two. Threads are numbered as they first ask, so
/// up to `len` threads get slots of their own.
pub fn thread_slot(len: usize) -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static INDEX: usize = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    INDEX.with(|index| *index) & (len - 1)
}

impl<T> SnapshotCell<T> {
    pub fn from_pointee(val: T) -> Self {
        Self::new(Arc::new(val))
    }
}

impl<T: ?Sized> SnapshotCell<T> {
    pub fn new(arc: Arc<T>) -> Self {
        Self {
            current: RwLock::new(arc),
            generation: AtomicU64::new(0),
            slots: OnceLock::new(),
        }
    }

    /// Allocated on first use, so a holder never loaded costs nothing per thread.
    fn slots(&self) -> &[Slot<T>] {
        self.slots
            .get_or_init(|| (0..slot_count()).map(|_| Slot(Mutex::new(None))).collect())
    }

    /// The snapshot stays the same for the whole query even if the value is replaced meanwhile.
    pub fn load(&self) -> Snapshot<T> {
        let slots = self.slots();
        let mut slot = slots[thread_slot(slots.len())].0.lock_recover();
        let generation = self.generation.load(Ordering::Acquire);
        if let Some((seen, local)) = &*slot {
            if *seen == generation {
                return Snapshot(Arc::clone(local));
            }
        }
        let (generation, value) = {
            let current = self
                .current
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            (
                self.generation.load(Ordering::Relaxed),
                Arc::clone(&current),
            )
        };
        let local = Arc::new(value);
        *slot = Some((generation, Arc::clone(&local)));
        Snapshot(local)
    }

    /// The shared Arc itself. Every call writes its count, so keep this off per-query paths.
    pub fn load_full(&self) -> Arc<T> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// Snapshots already taken are untouched; every load after this returns sees `val`.
    pub fn store(&self, val: Arc<T>) {
        let old = {
            let mut current = self
                .current
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let old = std::mem::replace(&mut *current, val);
            self.generation.fetch_add(1, Ordering::Release);
            old
        };
        self.forget_loaded();
        drop(old);
    }

    /// Builds the new value from the current one under the write lock, so concurrent updates
    /// serialize; load then store would let two updates overwrite each other. Locking the same
    /// holder inside the closure deadlocks.
    pub fn update(&self, update: impl FnOnce(&T) -> T)
    where
        T: Sized,
    {
        let old = {
            let mut guard = self
                .current
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let next = Arc::new(update(guard.as_ref()));
            let old = std::mem::replace(&mut *guard, next);
            self.generation.fetch_add(1, Ordering::Release);
            old
        };
        self.forget_loaded();
        drop(old);
    }

    /// Frees the old value: a load that read it holds its slot until it has stored it, so clearing
    /// each slot under its lock leaves none holding it.
    fn forget_loaded(&self) {
        for slot in self.slots() {
            let stale = slot.0.lock_recover().take();
            drop(stale);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_store() {
        let s = SnapshotCell::from_pointee(10u32);
        assert_eq!(*s.load(), 10);
        s.store(Arc::new(20));
        assert_eq!(*s.load(), 20);

        let a = s.load();
        s.store(Arc::new(30));
        assert_eq!(*a, 20);
        assert_eq!(*s.load(), 30);
    }

    #[test]
    fn every_thread_sees_a_store_at_once() {
        let value = Arc::new(SnapshotCell::from_pointee(0usize));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let value = value.clone();
                std::thread::spawn(move || {
                    assert_eq!(*value.load(), 0);
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        value.store(Arc::new(1));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let value = value.clone();
                std::thread::spawn(move || {
                    assert_eq!(
                        *value.load(),
                        1,
                        "교체한 뒤에는 어느 스레드도 이전 값을 읽으면 안 됩니다"
                    );
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn a_slot_a_store_has_not_cleared_yet_is_not_served() {
        let value = SnapshotCell::from_pointee(1u32);
        let old = value.load();
        value.store(Arc::new(2));
        // A store clears the slots one at a time; this one is put back as if not reached yet.
        let slots = value.slots();
        *slots[thread_slot(slots.len())].0.lock_recover() = Some((0, Arc::clone(&old.0)));
        assert_eq!(
            *value.load(),
            2,
            "다른 스레드가 새 값을 본 뒤에는 아직 비워지지 않은 슬롯의 이전 값을 내면 안 됩니다"
        );
    }

    #[test]
    fn a_replaced_value_is_freed_once_no_snapshot_holds_it() {
        let first = Arc::new(1u32);
        let value = SnapshotCell::new(first.clone());
        let held = value.load();
        value.store(Arc::new(2));
        assert_eq!(
            Arc::strong_count(&first),
            2,
            "들고 있는 스냅샷이 이전 값을 붙잡습니다"
        );
        drop(held);
        assert_eq!(
            Arc::strong_count(&first),
            1,
            "슬롯이 교체된 값을 붙잡고 있으면 안 됩니다"
        );
    }

    #[test]
    /// Otherwise one writer's change would be lost.
    fn update_serializes_concurrent_writers() {
        let value = Arc::new(SnapshotCell::from_pointee(0usize));
        let mut threads = Vec::new();
        for _ in 0..8 {
            let value = value.clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..1_000 {
                    value.update(|current| current + 1);
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(*value.load(), 8_000);
    }
}
