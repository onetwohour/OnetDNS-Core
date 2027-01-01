//! SipHash: a multiply-xor mix has collisions that hold under every key.

use std::borrow::Borrow;
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::bounded_map::Prehashed;
use crate::memory::Leftover;
use crate::{BoundedMap, MutexExt};

/// Past this, more shards only spread the same work over more cache lines.
const MAX_SHARDS: usize = 256;

/// Fewer would make a shard evict by accident of placement rather than by use.
const MIN_PER_SHARD: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct Hashed<K> {
    hash: u64,
    key: K,
}

impl<K> Hashed<K> {
    pub fn by(hasher: &RandomState, key: K) -> Self
    where
        K: Hash,
    {
        Self {
            hash: hasher.hash_one(&key),
            key,
        }
    }

    /// Not the hash `by` gives, as `[u8]` hashes its length too.
    pub fn by_bytes(hasher: &RandomState, key: K) -> Self
    where
        K: Borrow<[u8]>,
    {
        let mut state = hasher.build_hasher();
        state.write(key.borrow());
        Self {
            hash: state.finish(),
            key,
        }
    }

    pub fn salted(self, salt: u64) -> Self {
        Self {
            hash: self.hash ^ salt,
            key: self.key,
        }
    }

    /// `to` keeps what the key hashes to.
    pub fn map<T>(self, to: impl FnOnce(K) -> T) -> Hashed<T> {
        Hashed {
            hash: self.hash,
            key: to(self.key),
        }
    }

    pub fn borrowed<Q: ?Sized>(&self) -> Hashed<&Q>
    where
        K: Borrow<Q>,
    {
        Hashed {
            hash: self.hash,
            key: self.key.borrow(),
        }
    }

    pub fn key(&self) -> &K {
        &self.key
    }

    pub fn hash_value(&self) -> u64 {
        self.hash
    }
}

impl<K: PartialEq> PartialEq for Hashed<K> {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.key == other.key
    }
}

impl<K: Eq> Eq for Hashed<K> {}

impl<K> Hash for Hashed<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

/// The shard index takes bits the map's slot and control byte do not.
pub type HashedMap<K, V> = HashMap<Hashed<K>, V, Prehashed>;

pub struct Sharded<T> {
    shards: Box<[Mutex<T>]>,
    mask: usize,
    hasher: RandomState,
}

impl<K: Hash + Eq, V> Sharded<BoundedMap<K, V>> {
    pub fn maps(capacity: usize) -> Self {
        Self::with_hasher(capacity, |part, hasher| {
            BoundedMap::with_hasher(part, hasher.clone())
        })
    }

    pub fn weighted_maps(capacity: usize, allowance: usize) -> Self {
        Self::with_hasher(capacity, |part, hasher| {
            BoundedMap::weighted(part, part.saturating_mul(allowance), hasher.clone())
        })
    }

    pub fn claiming(self, leftover: &Arc<Leftover>, bytes: usize) -> Self {
        let claim = leftover.claim(bytes);
        for shard in &self.shards {
            shard.lock_recover().claim(claim.clone());
        }
        self
    }

    pub fn put(&self, key: K, val: V, bytes: usize) {
        let hash = self.hash(&key);
        self.lock_hashed(hash).put_hashed(hash, key, val, bytes);
    }

    pub fn pop<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash(key);
        self.lock_hashed(hash).pop_hashed(hash, key)
    }
}

impl<T> Sharded<T> {
    pub fn new(capacity: usize, mut make: impl FnMut(usize) -> T) -> Self {
        Self::with_hasher(capacity, |part, _| make(part))
    }

    pub fn per_core(mut make: impl FnMut() -> T) -> Self {
        Self::with_hasher(usize::MAX, |_, _| make())
    }

    pub fn with_hasher(capacity: usize, mut make: impl FnMut(usize, &RandomState) -> T) -> Self {
        let hasher = RandomState::new();
        let capacity = capacity.max(1);
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let fit = (capacity / MIN_PER_SHARD).max(1);
        let count = (cores * 4)
            .next_power_of_two()
            .min(MAX_SHARDS)
            .min(1 << fit.ilog2());
        let (base, extra) = (capacity / count, capacity % count);
        Self {
            shards: (0..count)
                .map(|index| Mutex::new(make(base + usize::from(index < extra), &hasher)))
                .collect(),
            mask: count - 1,
            hasher,
        }
    }

    pub fn hash<Q: Hash + ?Sized>(&self, key: &Q) -> u64 {
        self.hasher.hash_one(key)
    }

    pub fn lock<Q: Hash + ?Sized>(&self, key: &Q) -> MutexGuard<'_, T> {
        self.lock_hashed(self.hash(key))
    }

    pub fn hashed<K: Hash>(&self, key: K) -> Hashed<K> {
        Hashed::by(&self.hasher, key)
    }

    pub fn lock_for<K>(&self, key: &Hashed<K>) -> MutexGuard<'_, T> {
        self.lock_hashed(key.hash)
    }

    pub fn lock_hashed(&self, hash: u64) -> MutexGuard<'_, T> {
        self.shards[self.index(hash)].lock_recover()
    }

    pub fn try_lock_hashed(&self, hash: u64) -> Option<MutexGuard<'_, T>> {
        match self.shards[self.index(hash)].try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Drop each guard before taking the next.
    pub fn each(&self) -> impl Iterator<Item = MutexGuard<'_, T>> {
        self.shards.iter().map(|shard| shard.lock_recover())
    }

    /// The high half; a `BoundedMap` keys its index by the low half.
    fn index(&self, hash: u64) -> usize {
        (hash >> 32) as usize & self.mask
    }
}

#[cfg(test)]
#[path = "../tests/unit/sharded.rs"]
mod tests;
