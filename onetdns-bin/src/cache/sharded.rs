//! Read-mostly maps keyed by name bytes.
//!
//! `ReadMostly` places keys with SipHash. A cheaper multiply-xor mix has collisions that hold under
//! every key, so chosen names would land in one trie leaf whatever the process secret.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use onetdns_core::{BoundedMap, KeyCounts, Sharded, SnapshotCell};

use super::store::ENTRY_ALLOWANCE;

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
    shards: Box<[SnapshotCell<Option<Node<V>>>]>,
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
            shards: (0..shards)
                .map(|_| SnapshotCell::from_pointee(None))
                .collect(),
            depth,
            present: KeyCounts::new(capacity.saturating_mul(8).min(1 << 20)),
            hasher: RandomState::new(),
        }
    }

    fn place(&self, key: &[u8]) -> (u64, &SnapshotCell<Option<Node<V>>>) {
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
}

/// A `ReadMostly` of at most `capacity` values taken from answers, charged their memory as the
/// response cache charges its entries. A read marks its entry used without a lock, writing only the
/// first time after each eviction pass, and eviction gives a used entry another round, as
/// `BoundedMap` does for the reads it sees.
pub(crate) struct BoundedReadMostly<V> {
    map: ReadMostly<Marked<V>>,
    /// The stored keys in eviction order. A key's writes to `map` happen under its shard here.
    order: Sharded<BoundedMap<Box<[u8]>, ()>>,
}

struct Marked<V> {
    value: V,
    used: AtomicBool,
}

impl<V> BoundedReadMostly<V> {
    pub(crate) fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            map: ReadMostly::new(capacity),
            order: Sharded::weighted_maps(capacity, ENTRY_ALLOWANCE),
        }
    }

    pub(crate) fn with<R>(&self, key: &[u8], read: impl FnOnce(&V) -> R) -> Option<R> {
        self.map.with(key, |entry| {
            if !entry.used.load(Ordering::Relaxed) {
                entry.used.store(true, Ordering::Relaxed);
            }
            read(&entry.value)
        })
    }

    /// Charges the entry its key and the `bytes` its value holds. Readers see the value only once
    /// the order has taken it.
    pub(crate) fn insert(&self, key: &[u8], value: V, bytes: usize) {
        let mut order = self.order.lock(key);
        let map = &self.map;
        let existed = order.contains_key(key);
        // Pairs with this key that leave: the one an overwrite replaces, then the new one if dropped.
        let mut left = 0;
        order.put_weighted_with(
            key.into(),
            (),
            key.len() + bytes,
            |held, ()| {
                map.with(held, |entry| entry.used.swap(false, Ordering::Relaxed))
                    .unwrap_or(false)
            },
            |gone, ()| {
                if *gone == *key {
                    left += 1;
                } else {
                    map.remove(&gone);
                }
            },
        );
        if left == usize::from(existed) {
            let used = AtomicBool::new(false);
            map.insert(key, Arc::new(Marked { value, used }));
        } else {
            map.remove(key);
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/sharded.rs"]
mod tests;
