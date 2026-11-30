//! State split into shards by a keyed hash of the key bytes, so threads working on different keys
//! rarely take the same lock.
//!
//! Placement hashes with SipHash. A cheaper multiply-xor mix has collisions that hold under every
//! key, so chosen names would land in one shard, or one trie leaf, whatever the process secret.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use onetdns_core::{ArcSwap, BoundedMap, MutexExt};

/// Past this, more shards only spread the same work over more cache lines.
const MAX_SHARDS: usize = 256;

/// Fewer would make a shard evict by accident of placement rather than by use.
const MIN_PER_SHARD: usize = 64;

pub(crate) struct Sharded<T> {
    shards: Box<[Mutex<T>]>,
    mask: usize,
    hasher: RandomState,
}

/// The high half picks the shard; a `BoundedMap` keys its index by the low half.
fn shard_of(hash: u64, mask: usize) -> usize {
    (hash >> 32) as usize & mask
}

impl<K: std::hash::Hash + Eq, V> Sharded<BoundedMap<K, V>> {
    /// The maps hash with the shards' hasher, so one `hash` both picks the shard and finds the key.
    pub(crate) fn maps(capacity: usize) -> Self {
        Self::build(capacity, |part, hasher| {
            BoundedMap::with_hasher(part, hasher.clone())
        })
    }
}

impl<T> Sharded<T> {
    /// A few shards per core, each built by `make` with its part of `capacity`.
    pub(crate) fn new(capacity: usize, mut make: impl FnMut(usize) -> T) -> Self {
        Self::build(capacity, |part, _| make(part))
    }

    fn build(capacity: usize, mut make: impl FnMut(usize, &RandomState) -> T) -> Self {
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

    pub(crate) fn hash(&self, key: &[u8]) -> u64 {
        self.hasher.hash_one(key)
    }

    pub(crate) fn lock(&self, key: &[u8]) -> MutexGuard<'_, T> {
        self.lock_hashed(self.hash(key))
    }

    /// `hash` from [`Self::hash`].
    pub(crate) fn lock_hashed(&self, hash: u64) -> MutexGuard<'_, T> {
        self.shards[shard_of(hash, self.mask)].lock_recover()
    }

    /// None while another thread holds the shard. `hash` from [`Self::hash`].
    pub(crate) fn try_lock_hashed(&self, hash: u64) -> Option<MutexGuard<'_, T>> {
        match self.shards[shard_of(hash, self.mask)].try_lock() {
            Ok(guard) => Some(guard),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }

    /// Locks one shard at a time; drop each guard before taking the next.
    pub(crate) fn each(&self) -> impl Iterator<Item = MutexGuard<'_, T>> {
        self.shards.iter().map(|shard| shard.lock_recover())
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.shards.len()
    }
}

/// Fast and keyed, but chosen keys can share a result under every key: a top-bit difference in one
/// word passes through the multiply unchanged and cancels against one in the next. Fit only where a
/// collision costs a lookup and nothing more.
fn counter_hash(key: &[u8], keys: [u64; 2]) -> u64 {
    const M: u64 = 0x9ddf_ea08_eb38_2d69;
    let mut hash = M.wrapping_mul((key.len() as u64).wrapping_add(1) ^ keys[0]);
    let mut chunks = key.chunks_exact(8);
    for chunk in &mut chunks {
        let word = u64::from_le_bytes(chunk.try_into().expect("Eight-byte chunk"));
        hash = (hash ^ word).wrapping_mul(M);
        hash ^= keys[1];
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = 0u64;
        for &byte in rem {
            tail = (tail << 8) | u64::from(byte);
        }
        hash = (hash ^ tail).wrapping_mul(M);
    }
    hash ^= keys[1].rotate_left(17);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(M);
    hash ^ (hash >> 32)
}

/// How many stored keys hash to each counter. A key whose counter is zero is certainly absent, so a
/// lookup skips the lock or map behind it. The counters are written only as keys come and go. Most
/// lookups end here, so they use `counter_hash` rather than SipHash.
pub(crate) struct KeyCounts {
    counters: Box<[AtomicU32]>,
    hash_keys: [u64; 2],
}

impl KeyCounts {
    /// `len` is rounded up to a power of two.
    pub(crate) fn new(len: usize) -> Self {
        Self {
            counters: (0..len.max(1).next_power_of_two())
                .map(|_| AtomicU32::new(0))
                .collect(),
            hash_keys: [
                u64::from_le_bytes(onetdns_core::random_array()),
                u64::from_le_bytes(onetdns_core::random_array()),
            ],
        }
    }

    fn counter(&self, key: &[u8]) -> &AtomicU32 {
        let hash = counter_hash(key, self.hash_keys);
        &self.counters[hash as usize & (self.counters.len() - 1)]
    }

    pub(crate) fn may_hold(&self, key: &[u8]) -> bool {
        self.counter(key).load(Ordering::Relaxed) != 0
    }

    /// Before the key can be found, so a reader that sees zero never misses a key stored earlier.
    pub(crate) fn add(&self, key: &[u8]) {
        self.counter(key).fetch_add(1, Ordering::Relaxed);
    }

    /// After the key is gone.
    pub(crate) fn remove(&self, key: &[u8]) {
        self.counter(key).fetch_sub(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn total(&self) -> u32 {
        self.counters
            .iter()
            .map(|counter| counter.load(Ordering::Relaxed))
            .sum()
    }
}

/// Capacity per shard of a `ReadMostly` while it has fewer than the maximum.
const READ_MOSTLY_PER_SHARD: usize = 256;

/// Writers to one shard take turns.
const READ_MOSTLY_MAX_SHARDS: usize = 16;

/// Hash bits below this pick the shard; the trie levels take the bits above.
const READ_MOSTLY_SHARD_BITS: u32 = READ_MOSTLY_MAX_SHARDS.trailing_zeros();

const BRANCH_BITS: u32 = 5;
const BRANCH: usize = 1 << BRANCH_BITS;

/// The trie is made deep enough that a leaf holds about this many entries.
const LEAF_ENTRIES: usize = 8;

/// Keeps the trie's hash bits within the 64 a hash has.
const MAX_DEPTH: u32 = (64 - READ_MOSTLY_SHARD_BITS) / BRANCH_BITS;

/// A map read on every query and written rarely. Reads take no lock and write no shared memory.
/// Each shard is a trie that a write copies only along the path to its key, so a write costs the
/// same at any capacity. A key with no entry is usually answered by a counter alone.
pub(crate) struct ReadMostly<V> {
    shards: Box<[ArcSwap<Option<Node<V>>>]>,
    /// Levels from a shard's root down to its leaves.
    depth: u32,
    present: KeyCounts,
    hasher: RandomState,
}

/// Never changed once built: a write builds new nodes along one path and shares the rest with
/// readers of the old trie.
enum Node<V> {
    Branch(Arc<[Option<Node<V>>; BRANCH]>),
    Leaf(Arc<[(Arc<[u8]>, Arc<V>)]>),
}

impl<V> Clone for Node<V> {
    fn clone(&self) -> Self {
        match self {
            Node::Branch(children) => Node::Branch(Arc::clone(children)),
            Node::Leaf(entries) => Node::Leaf(Arc::clone(entries)),
        }
    }
}

fn child_index(hash: u64, level: u32) -> usize {
    (hash >> (READ_MOSTLY_SHARD_BITS + BRANCH_BITS * level)) as usize & (BRANCH - 1)
}

impl<V> Node<V> {
    fn get(&self, hash: u64, key: &[u8]) -> Option<&Arc<V>> {
        let mut node = self;
        let mut level = 0;
        loop {
            match node {
                Node::Branch(children) => {
                    node = children[child_index(hash, level)].as_ref()?;
                    level += 1;
                }
                Node::Leaf(entries) => {
                    return entries
                        .iter()
                        .find(|(stored, _)| **stored == *key)
                        .map(|(_, value)| value);
                }
            }
        }
    }

    /// `node` with `key` set, and whether the key is new.
    fn inserted(
        node: Option<&Self>,
        level: u32,
        depth: u32,
        hash: u64,
        key: &[u8],
        value: Arc<V>,
    ) -> (Self, bool) {
        if level == depth {
            let old: &[(Arc<[u8]>, Arc<V>)] = match node {
                Some(Node::Leaf(entries)) => entries,
                _ => &[],
            };
            let mut entries = Vec::with_capacity(old.len() + 1);
            entries.extend(old.iter().filter(|(stored, _)| **stored != *key).cloned());
            let added = entries.len() == old.len();
            entries.push((key.into(), value));
            return (Node::Leaf(entries.into()), added);
        }
        let mut children: [Option<Self>; BRANCH] = match node {
            Some(Node::Branch(children)) => (**children).clone(),
            _ => std::array::from_fn(|_| None),
        };
        let index = child_index(hash, level);
        let (child, added) =
            Self::inserted(children[index].as_ref(), level + 1, depth, hash, key, value);
        children[index] = Some(child);
        (Node::Branch(Arc::new(children)), added)
    }

    /// None if `key` is absent; otherwise the node without it, None once it is left empty.
    fn removed(&self, level: u32, hash: u64, key: &[u8]) -> Option<Option<Self>> {
        match self {
            Node::Leaf(entries) => {
                let at = entries.iter().position(|(stored, _)| **stored == *key)?;
                let rest: Arc<[_]> = entries[..at]
                    .iter()
                    .chain(&entries[at + 1..])
                    .cloned()
                    .collect();
                Some(if rest.is_empty() {
                    None
                } else {
                    Some(Node::Leaf(rest))
                })
            }
            Node::Branch(children) => {
                let index = child_index(hash, level);
                let child = children[index].as_ref()?.removed(level + 1, hash, key)?;
                let mut children = (**children).clone();
                children[index] = child;
                Some(if children.iter().all(Option::is_none) {
                    None
                } else {
                    Some(Node::Branch(Arc::new(children)))
                })
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        match self {
            Node::Branch(children) => children.iter().flatten().map(Node::len).sum(),
            Node::Leaf(entries) => entries.len(),
        }
    }

    #[cfg(test)]
    fn largest_leaf(&self) -> usize {
        match self {
            Node::Branch(children) => children
                .iter()
                .flatten()
                .map(Node::largest_leaf)
                .max()
                .unwrap_or(0),
            Node::Leaf(entries) => entries.len(),
        }
    }
}

impl<V> ReadMostly<V> {
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        let shards = (capacity / READ_MOSTLY_PER_SHARD)
            .max(1)
            .next_power_of_two()
            .min(READ_MOSTLY_MAX_SHARDS);
        let per_shard = capacity.div_ceil(shards);
        let mut depth = 0;
        while depth < MAX_DEPTH && BRANCH.pow(depth).saturating_mul(LEAF_ENTRIES) < per_shard {
            depth += 1;
        }
        Self {
            shards: (0..shards).map(|_| ArcSwap::from_pointee(None)).collect(),
            depth,
            present: KeyCounts::new(capacity.saturating_mul(8).min(1 << 20)),
            hasher: RandomState::new(),
        }
    }

    fn place(&self, key: &[u8]) -> (u64, &ArcSwap<Option<Node<V>>>) {
        let hash = self.hasher.hash_one(key);
        (hash, &self.shards[hash as usize & (self.shards.len() - 1)])
    }

    pub(crate) fn with<R>(&self, key: &[u8], read: impl FnOnce(&V) -> R) -> Option<R> {
        if !self.present.may_hold(key) {
            return None;
        }
        let (hash, shard) = self.place(key);
        let root = shard.load();
        root.as_ref()?.get(hash, key).map(|value| read(value))
    }

    pub(crate) fn get(&self, key: &[u8]) -> Option<Arc<V>> {
        if !self.present.may_hold(key) {
            return None;
        }
        let (hash, shard) = self.place(key);
        let root = shard.load();
        root.as_ref()?.get(hash, key).cloned()
    }

    pub(crate) fn insert(&self, key: &[u8], value: Arc<V>) {
        let (hash, shard) = self.place(key);
        shard.update(|root| {
            let (root, added) = Node::inserted(root.as_ref(), 0, self.depth, hash, key, value);
            if added {
                self.present.add(key);
            }
            Some(root)
        });
    }

    pub(crate) fn remove(&self, key: &[u8]) {
        if self.with(key, |_| ()).is_none() {
            return;
        }
        let (hash, shard) = self.place(key);
        let mut removed = false;
        shard.update(
            |root| match root.as_ref().and_then(|node| node.removed(0, hash, key)) {
                Some(next) => {
                    removed = true;
                    next
                }
                None => root.clone(),
            },
        );
        if removed {
            self.present.remove(key);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.load().as_ref().map_or(0, Node::len))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Equal under `counter_hash` whatever its key: each flips the top bit of an even number of
    /// eight-byte words.
    fn keys_colliding_under_every_seed() -> Vec<[u8; 64]> {
        (0..64u32)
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
                key
            })
            .collect()
    }

    #[test]
    fn keys_chosen_to_collide_spread_over_shards_and_leaves() {
        let keys = keys_colliding_under_every_seed();
        let seed = [
            u64::from_le_bytes(onetdns_core::random_array()),
            u64::from_le_bytes(onetdns_core::random_array()),
        ];
        assert!(
            keys.iter()
                .all(|key| counter_hash(key, seed) == counter_hash(&keys[0], seed)),
            "이 키들은 어떤 시드에서도 counter_hash 가 같아야 아래 검사가 의미가 있습니다"
        );

        let sharded = Sharded::new(1 << 16, |_| ());
        let used: std::collections::HashSet<usize> = keys
            .iter()
            .map(|key| shard_of(sharded.hash(key), sharded.mask))
            .collect();
        assert!(used.len() > 1, "고른 키들이 한 샤드에 몰리면 안 됩니다");

        let map = ReadMostly::new(keys.len());
        for key in &keys {
            map.insert(key, Arc::new(()));
        }
        let largest = map
            .shards
            .iter()
            .map(|shard| shard.load().as_ref().map_or(0, Node::largest_leaf))
            .max()
            .unwrap_or(0);
        assert!(
            largest <= 16,
            "고른 키들이 trie 잎 하나에 {largest}개 쌓였습니다"
        );
    }

    #[test]
    fn read_mostly_counts_keys_so_misses_skip_the_maps() {
        let map = ReadMostly::new(1_000);
        map.insert(b"a", Arc::new(1));
        map.insert(b"a", Arc::new(2));
        map.insert(b"b", Arc::new(3));
        assert_eq!(map.with(b"a", |value| *value), Some(2));
        assert_eq!(map.get(b"c"), None);
        let counted = || {
            map.present
                .counters
                .iter()
                .map(|counter| counter.load(Ordering::Relaxed))
                .sum::<u32>()
        };
        assert_eq!(counted(), 2, "같은 키를 다시 넣어도 한 번만 세야 합니다");
        map.remove(b"a");
        map.remove(b"a");
        assert_eq!(counted(), 1);
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn read_mostly_write_copies_one_path_and_shares_the_rest() {
        let map = ReadMostly::new(10_000_000);
        assert!(
            map.depth >= 3,
            "큰 용량에서는 trie가 깊어야 쓰기 하나가 한 경로만 복사합니다"
        );
        let keys: Vec<[u8; 4]> = (0..4_000u32).map(u32::to_be_bytes).collect();
        for (value, key) in keys.iter().enumerate() {
            map.insert(key, Arc::new(value));
        }
        let shard = &map.shards[0];
        let extra = (4_000u32..)
            .map(u32::to_be_bytes)
            .find(|key| std::ptr::eq(map.place(key).1, shard))
            .unwrap();
        let before = shard.load();
        map.insert(&extra, Arc::new(0));
        let after = shard.load();
        let (Some(Node::Branch(before)), Some(Node::Branch(after))) = (&*before, &*after) else {
            panic!("큰 용량의 trie 뿌리는 가지여야 합니다");
        };
        let shared = before
            .iter()
            .zip(after.iter())
            .filter(|pair| match pair {
                (Some(Node::Branch(old)), Some(Node::Branch(new))) => Arc::ptr_eq(old, new),
                (None, None) => true,
                _ => false,
            })
            .count();
        assert_eq!(
            shared,
            BRANCH - 1,
            "쓰기 하나는 키로 가는 가지 하나만 새로 만들어야 합니다"
        );

        for (value, key) in keys.iter().enumerate() {
            assert_eq!(map.with(key, |stored| *stored), Some(value));
        }
        assert_eq!(map.len(), keys.len() + 1);
        for key in keys.iter().chain([&extra]) {
            map.remove(key);
        }
        assert!(
            map.shards.iter().all(|shard| shard.load().is_none()),
            "빈 가지는 잘려 나가야 합니다"
        );
        assert!(map
            .present
            .counters
            .iter()
            .all(|counter| counter.load(Ordering::Relaxed) == 0));
    }

    #[test]
    fn shards_split_the_capacity_and_small_maps_stay_whole() {
        let small = Sharded::new(MIN_PER_SHARD * 2 - 1, |part| part);
        assert_eq!(
            small.count(),
            1,
            "작은 용량은 한 조각에 모아야 축출이 키의 배치에 좌우되지 않습니다"
        );
        assert_eq!(*small.lock(b"any"), MIN_PER_SHARD * 2 - 1);

        let large = Sharded::new(1_000_003, |part| part);
        assert!(large.count().is_power_of_two() && large.count() <= MAX_SHARDS);
        assert_eq!(large.each().map(|part| *part).sum::<usize>(), 1_000_003);
    }
}
