use std::ops::Deref;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use crate::MutexExt;

/// Each thread loads through a slot of its own: the shared count would bounce.
pub struct SnapshotCell<T: ?Sized> {
    current: RwLock<Arc<T>>,
    /// Raised under the write lock with each replacement.
    generation: AtomicU64,
    slots: OnceLock<Box<[Slot<T>]>>,
}

/// Padded so two threads' slots never share a cache line.
#[repr(align(128))]
struct Slot<T: ?Sized>(Mutex<Option<(u64, Arc<Arc<T>>)>>);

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
    pub fn as_arc(&self) -> &Arc<T> {
        &self.0
    }
}

impl<T: ?Sized + std::fmt::Debug> std::fmt::Debug for Snapshot<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (**self).fmt(f)
    }
}

/// Four per core, so the threads besides the workers rarely share one.
pub fn slot_count() -> usize {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    (threads * 4).next_power_of_two().min(256)
}

/// `len` must be a power of two.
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

impl<T: Default> Default for SnapshotCell<T> {
    fn default() -> Self {
        Self::from_pointee(T::default())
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

    fn slots(&self) -> &[Slot<T>] {
        self.slots
            .get_or_init(|| (0..slot_count()).map(|_| Slot(Mutex::new(None))).collect())
    }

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

    /// Every call writes the shared count, so keep this off per-query paths.
    pub fn load_full(&self) -> Arc<T> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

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

    /// Locking the same cell inside the closure deadlocks.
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

    /// A load holds its slot until it has stored the value, so no old one stays.
    fn forget_loaded(&self) {
        for slot in self.slots() {
            let stale = slot.0.lock_recover().take();
            drop(stale);
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/snapshot.rs"]
mod tests;
