//! State split into shards by a keyed hash of the key bytes, so threads working on different keys
//! rarely take the same lock.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use onetdns_core::{ArcSwap, MutexExt};

/// Past this, more shards only spread the same work over more cache lines.
const MAX_SHARDS: usize = 256;

/// Fewer would make a per-shard LRU evict by accident of placement rather than by recency.
const MIN_PER_SHARD: usize = 64;

pub(crate) struct Sharded<T> {
    shards: Box<[Mutex<T>]>,
    mask: usize,
    hash_keys: [u64; 2],
}

impl<T> Sharded<T> {
    /// A few shards per core, each built by `make` with its part of `capacity`.
    pub(crate) fn new(capacity: usize, mut make: impl FnMut(usize) -> T) -> Self {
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
                .map(|index| Mutex::new(make(base + usize::from(index < extra))))
                .collect(),
            mask: count - 1,
            hash_keys: crate::wirecache::random_shard_hash_keys(),
        }
    }

    pub(crate) fn lock(&self, key: &[u8]) -> MutexGuard<'_, T> {
        let index = crate::wirecache::shard_hash(key, self.hash_keys) as usize & self.mask;
        self.shards[index].lock_recover()
    }

    /// None while another thread holds the shard.
    pub(crate) fn try_lock(&self, key: &[u8]) -> Option<MutexGuard<'_, T>> {
        let index = crate::wirecache::shard_hash(key, self.hash_keys) as usize & self.mask;
        match self.shards[index].try_lock() {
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

/// How many stored keys hash to each counter. A key whose counter is zero is certainly absent, so a
/// lookup skips the lock or map behind it. The counters are written only as keys come and go.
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
            hash_keys: crate::wirecache::random_shard_hash_keys(),
        }
    }

    fn counter(&self, key: &[u8]) -> &AtomicU32 {
        let hash = crate::wirecache::shard_hash(key, self.hash_keys);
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
    hash_keys: [u64; 2],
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
            hash_keys: crate::wirecache::random_shard_hash_keys(),
        }
    }

    fn place(&self, key: &[u8]) -> (u64, &ArcSwap<Option<Node<V>>>) {
        let hash = crate::wirecache::shard_hash(key, self.hash_keys);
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
            "작은 용량은 한 조각에 모아야 LRU 순서가 유지됩니다"
        );
        assert_eq!(*small.lock(b"any"), MIN_PER_SHARD * 2 - 1);

        let large = Sharded::new(1_000_003, |part| part);
        assert!(large.count().is_power_of_two() && large.count() <= MAX_SHARDS);
        assert_eq!(large.each().map(|part| *part).sum::<usize>(), 1_000_003);
    }
}
