//! State split into shards by a keyed hash, so threads working on different keys rarely take the
//! same lock.
//!
//! Placement hashes with SipHash. A cheaper multiply-xor mix has collisions that hold under every
//! key, so chosen keys would land in one shard whatever the process secret.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use std::sync::{Mutex, MutexGuard};

use crate::bounded_map::IdentityHasher;
use crate::{BoundedMap, MutexExt};

/// Past this, more shards only spread the same work over more cache lines.
const MAX_SHARDS: usize = 256;

/// Fewer would make a shard evict by accident of placement rather than by use.
const MIN_PER_SHARD: usize = 64;

/// A key with its hash from [`Sharded::hashed`]: its shard and its slot in a [`HashedMap`] both use
/// that one hash.
#[derive(Debug, Clone)]
pub struct Hashed<K> {
    hash: u64,
    key: K,
}

impl<K> Hashed<K> {
    pub fn key(&self) -> &K {
        &self.key
    }

    /// For the `_hashed` lookups of a [`BoundedMap`] built with the shards' hasher.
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

/// Uses each key's hash as is. The shard index takes bits the map's slot and control byte do not.
pub type HashedMap<K, V> = HashMap<Hashed<K>, V, BuildHasherDefault<IdentityHasher>>;

pub struct Sharded<T> {
    shards: Box<[Mutex<T>]>,
    mask: usize,
    hasher: RandomState,
}

impl<K: Hash + Eq, V> Sharded<BoundedMap<K, V>> {
    /// The maps hash with the shards' hasher, so one `hash` both picks the shard and finds the key.
    pub fn maps(capacity: usize) -> Self {
        Self::with_hasher(capacity, |part, hasher| {
            BoundedMap::with_hasher(part, hasher.clone())
        })
    }

    /// `maps` for values charged their memory, `allowance` bytes per entry on average. Even an
    /// entry of the average size can be refused: see `BoundedMap::put_weighted`.
    pub fn weighted_maps(capacity: usize, allowance: usize) -> Self {
        Self::with_hasher(capacity, |part, hasher| {
            BoundedMap::weighted(part, part.saturating_mul(allowance), hasher.clone())
        })
    }
}

impl<T> Sharded<T> {
    /// A few shards per core, each built by `make` with its part of `capacity`.
    pub fn new(capacity: usize, mut make: impl FnMut(usize) -> T) -> Self {
        Self::with_hasher(capacity, |part, _| make(part))
    }

    /// A few shards per core, for state with no capacity to split among them.
    pub fn per_core(mut make: impl FnMut() -> T) -> Self {
        Self::with_hasher(usize::MAX, |_, _| make())
    }

    /// `new` that also hands `make` the shards' hasher, so a shard can find a key by the hash that
    /// picked it.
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
        Hashed {
            hash: self.hash(&key),
            key,
        }
    }

    /// The shard of a key from [`Self::hashed`].
    pub fn lock_for<K>(&self, key: &Hashed<K>) -> MutexGuard<'_, T> {
        self.lock_hashed(key.hash)
    }

    /// `hash` from [`Self::hash`].
    pub fn lock_hashed(&self, hash: u64) -> MutexGuard<'_, T> {
        self.shards[self.index(hash)].lock_recover()
    }

    /// None while another thread holds the shard. `hash` from [`Self::hash`].
    pub fn try_lock_hashed(&self, hash: u64) -> Option<MutexGuard<'_, T>> {
        match self.shards[self.index(hash)].try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Locks one shard at a time; drop each guard before taking the next.
    pub fn each(&self) -> impl Iterator<Item = MutexGuard<'_, T>> {
        self.shards.iter().map(|shard| shard.lock_recover())
    }

    /// The high half picks the shard; a `BoundedMap` keys its index by the low half.
    fn index(&self, hash: u64) -> usize {
        (hash >> 32) as usize & self.mask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hashed_key_finds_its_shard_and_slot_with_its_one_hash() {
        let table: Sharded<HashedMap<String, u32>> = Sharded::new(1024, |_| HashedMap::default());
        let key = table.hashed("a".to_string());
        table.lock_for(&key).insert(key.clone(), 1);
        assert_eq!(
            table.lock(&"a".to_string()).get(&key),
            Some(&1),
            "lock 과 lock_for 가 다른 shard 를 골랐습니다"
        );

        let twin = Hashed {
            hash: key.hash,
            key: "b".to_string(),
        };
        assert!(
            table.lock_for(&twin).get(&twin).is_none(),
            "해시가 같아도 키가 다르면 다른 항목이어야 합니다"
        );
    }

    #[test]
    fn shards_split_the_capacity_and_small_maps_stay_whole() {
        let small = Sharded::new(MIN_PER_SHARD * 2 - 1, |part| part);
        assert_eq!(
            small.shards.len(),
            1,
            "작은 용량은 한 샤드에 모아야 축출이 키의 배치에 좌우되지 않습니다"
        );
        assert_eq!(*small.lock(b"any".as_slice()), MIN_PER_SHARD * 2 - 1);

        let large = Sharded::new(1_000_003, |part| part);
        assert!(large.shards.len().is_power_of_two() && large.shards.len() <= MAX_SHARDS);
        assert_eq!(large.each().map(|part| *part).sum::<usize>(), 1_000_003);
    }

    #[test]
    fn placement_differs_per_process_and_resists_chosen_keys() {
        let first = Sharded::new(1 << 16, |_| ());
        let second = Sharded::new(1 << 16, |_| ());
        let moved = (0..1024u32)
            .filter(|key| first.index(first.hash(key)) != second.index(second.hash(key)))
            .count();
        assert!(
            moved > 512,
            "샤드 배치가 프로세스마다 달라야 합니다: {moved}"
        );

        // Equal under a multiply-xor mix whatever its key: each flips the top bit of an even
        // number of eight-byte words.
        let used: std::collections::HashSet<usize> = (0..64u32)
            .map(|bits| {
                let mut key = [b'a'; 64];
                for word in 0..6 {
                    if bits >> word & 1 == 1 {
                        key[word * 8 + 7] ^= 0x80;
                    }
                }
                if bits.count_ones() % 2 == 1 {
                    key[63] ^= 0x80;
                }
                first.index(first.hash(key.as_slice()))
            })
            .collect();
        assert!(used.len() > 1, "고른 키들이 한 샤드에 몰리면 안 됩니다");
    }
}
