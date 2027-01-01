//! Holds at most so many entries and bytes; `Order` picks what leaves.

use std::borrow::Borrow;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, BuildHasherDefault, Hash};
use std::num::NonZeroU32;
use std::sync::Arc;

use crate::memory::{queue_room, Claim};
use crate::order::{Digest, Order, Place, Places};

pub const MAX_CAPACITY: usize = u32::MAX as usize - 1;

/// For keys that carry their hash.
pub type Prehashed = BuildHasherDefault<identity::IdentityHasher>;

mod identity {
    use std::hash::Hasher;

    /// The multiply fills the top 7 bits, which std's map uses as its control byte.
    #[derive(Default)]
    pub struct IdentityHasher(u64);

    impl Hasher for IdentityHasher {
        fn finish(&self) -> u64 {
            self.0
        }

        fn write(&mut self, bytes: &[u8]) {
            let mut value = 0u64;
            for (shift, byte) in bytes.iter().take(8).enumerate() {
                value |= u64::from(*byte) << (shift * 8);
            }
            self.0 = value;
        }

        fn write_u32(&mut self, value: u32) {
            self.0 = u64::from(value).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        }

        fn write_u64(&mut self, value: u64) {
            self.0 = value;
        }
    }
}

/// One above the index, so that an `Option` of it takes no more room.
#[derive(Clone, Copy, PartialEq, Eq)]
struct NodeId(NonZeroU32);

impl NodeId {
    fn of(index: usize) -> Self {
        let id = u32::try_from(index + 1).ok().and_then(NonZeroU32::new);
        Self(id.expect("the capacity checked at construction keeps every index in range"))
    }

    fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

struct Node<K, V> {
    key: K,
    val: V,
    place: Place<NodeId>,
    chained: Option<NodeId>,
    digest: Digest,
}

enum Slot<K, V> {
    Node(Node<K, V>),
    Free(Option<NodeId>),
}

struct Nodes<K, V> {
    slots: Vec<Slot<K, V>>,
    free: Option<NodeId>,
    heads: Box<[Option<NodeId>]>,
}

pub struct BoundedMap<K, V, S = RandomState> {
    order: Order<NodeId>,
    nodes: Nodes<K, V>,
    hash_builder: S,
}

impl<K, V> BoundedMap<K, V> {
    /// The heads are a power of two, so fewer than two for each entry.
    pub const ENTRY_BYTES: usize =
        size_of::<Slot<K, V>>() + 2 * size_of::<Option<NodeId>>() + Order::<NodeId>::GHOST_BYTES;
}

impl<K: Hash + Eq, V> BoundedMap<K, V> {
    /// Panics above `MAX_CAPACITY`, past which an index has no `NodeId`.
    pub fn new(cap: usize) -> Self {
        Self::with_hasher(cap, RandomState::new())
    }
}

impl<K: Hash + Eq, V, S: BuildHasher> BoundedMap<K, V, S> {
    pub fn with_hasher(cap: usize, hasher: S) -> Self {
        Self::ordered(Order::counted(cap), hasher)
    }

    pub fn weighted(cap: usize, budget: usize, hasher: S) -> Self {
        Self::ordered(Order::weighted(cap, budget), hasher)
    }

    pub fn claim(&mut self, claim: Arc<Claim>) {
        self.order.claim(claim);
    }

    fn ordered(order: Order<NodeId>, hash_builder: S) -> Self {
        assert!(
            order.cap() <= MAX_CAPACITY,
            "map capacity must be less than u32::MAX"
        );
        Self {
            order,
            nodes: Nodes {
                slots: Vec::new(),
                free: None,
                heads: Box::default(),
            },
            hash_builder,
        }
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn cap(&self) -> usize {
        self.order.cap()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn heaviest(&self) -> usize {
        self.order.heaviest()
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.find(key).is_some()
    }

    /// Does not count as a use, so reading for stats changes nothing.
    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        Some(&self.nodes.node(self.find(key)?).val)
    }

    /// Does not count as a use, or background work would keep entries nobody asks for.
    pub fn peek_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let id = self.find(key)?;
        Some(&mut self.nodes.node_mut(id).val)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.nodes.slots.iter().filter_map(|slot| match slot {
            Slot::Node(node) => Some((&node.key, &node.val)),
            Slot::Free(_) => None,
        })
    }

    pub fn clear(&mut self) {
        self.order.clear();
        self.nodes.slots.clear();
        self.nodes.free = None;
        self.nodes.heads.fill(None);
    }

    fn digest<Q: Hash + ?Sized>(&self, key: &Q) -> Digest {
        self.hash_builder.hash_one(key) as Digest
    }

    fn find<Q>(&self, key: &Q) -> Option<NodeId>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.nodes.find(self.digest(key), key)
    }

    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.get_hashed(self.hash_builder.hash_one(key), key)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.get_mut_hashed(self.hash_builder.hash_one(key), key)
    }

    pub fn get_hashed<Q>(&mut self, hash: u64, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        self.get_mut_hashed(hash, key).map(|val| &*val)
    }

    pub fn get_mut_hashed<Q>(&mut self, hash: u64, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let id = self.nodes.find(hash as Digest, key)?;
        let node = self.nodes.node_mut(id);
        node.place.count_use();
        Some(&mut node.val)
    }

    pub fn put(&mut self, key: K, val: V) {
        self.put_weighted(key, val, 0);
    }

    /// Without memory nothing is inserted: a panic here would kill the server.
    pub fn put_weighted(&mut self, key: K, val: V, bytes: usize) {
        self.put_hashed(self.hash_builder.hash_one(&key), key, val, bytes);
    }

    pub fn put_hashed(&mut self, hash: u64, key: K, val: V, bytes: usize) {
        let digest = hash as Digest;
        self.store(digest, key, val, bytes, &mut |_, _| false, &mut |_, _| {});
        self.give_back();
    }

    /// `gone` receives every entry that leaves the map, and the new one if it is not stored.
    pub fn put_weighted_with(
        &mut self,
        key: K,
        val: V,
        bytes: usize,
        mut used: impl FnMut(&K, &V) -> bool,
        mut gone: impl FnMut(K, V),
    ) {
        self.store(self.digest(&key), key, val, bytes, &mut used, &mut gone);
        self.give_back();
    }

    fn store(
        &mut self,
        digest: Digest,
        key: K,
        val: V,
        bytes: usize,
        used: &mut impl FnMut(&K, &V) -> bool,
        gone: &mut impl FnMut(K, V),
    ) {
        let held = self.nodes.find(digest, &key);
        let Some(weight) = self.order.weigh(bytes) else {
            if let Some(id) = held {
                let old = self.remove(id);
                gone(old.key, old.val);
            }
            while self.order.is_over() && self.give_up(used, gone) {}
            return gone(key, val);
        };
        if let Some(id) = held {
            let node = self.nodes.node_mut(id);
            node.place.count_use();
            let old_key = std::mem::replace(&mut node.key, key);
            let old_val = std::mem::replace(&mut node.val, val);
            gone(old_key, old_val);
            self.order.reweigh(&mut self.nodes, id, weight);
            while self.order.is_over() && self.give_up(used, gone) {}
            return;
        }
        let main = self.order.recall(digest);
        while !self.order.has_room(weight) && self.give_up(used, gone) {}
        if !self.nodes.make_room(self.order.most_entries()) {
            self.give_up(used, gone);
            if !self.nodes.make_room(self.order.most_entries()) {
                return gone(key, val);
            }
        }
        let id = self.nodes.add(key, val, digest);
        self.order.push(&mut self.nodes, id, weight, main);
    }

    /// Compacting past an eighth too many keeps its cost to a few moves for each entry gone.
    fn give_back(&mut self) {
        let (live, held) = (self.order.len(), self.nodes.slots.capacity());
        if held <= live + live / 8 {
            return;
        }
        let room = queue_room(live, held)
            .unwrap_or(held)
            .min(self.order.most_entries());
        if held <= room + room / 8 {
            return;
        }
        let mut free = 0;
        for index in live..self.nodes.slots.len() {
            if let Slot::Node(_) = self.nodes.slots[index] {
                while let Slot::Node(_) = self.nodes.slots[free] {
                    free += 1;
                }
                self.nodes.slots.swap(free, index);
                self.order.relink(&mut self.nodes, NodeId::of(free));
            }
        }
        self.nodes.keep_first(live, room);
    }

    fn give_up(
        &mut self,
        used: &mut impl FnMut(&K, &V) -> bool,
        gone: &mut impl FnMut(K, V),
    ) -> bool {
        let evicted = self.evict_with(used);
        let left = evicted.is_some();
        if let Some((key, val)) = evicted {
            gone(key, val);
        }
        left
    }

    pub fn pop<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.pop_hashed(self.hash_builder.hash_one(key), key)
    }

    pub fn pop_hashed<Q>(&mut self, hash: u64, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let id = self.nodes.find(hash as Digest, key)?;
        Some(self.remove(id).val)
    }

    pub fn evict(&mut self) -> Option<(K, V)> {
        self.evict_with(|_, _| false)
    }

    pub fn evict_with(&mut self, mut used: impl FnMut(&K, &V) -> bool) -> Option<(K, V)> {
        let used = |nodes: &Nodes<K, V>, id| {
            let node = nodes.node(id);
            used(&node.key, &node.val)
        };
        let id = self.order.evict(&mut self.nodes, used)?;
        let node = self.nodes.take(id);
        Some((node.key, node.val))
    }

    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        for index in 0..self.nodes.slots.len() {
            let kept = match &mut self.nodes.slots[index] {
                Slot::Node(node) => keep(&node.key, &mut node.val),
                Slot::Free(_) => continue,
            };
            if !kept {
                self.remove(NodeId::of(index));
            }
        }
    }

    fn remove(&mut self, id: NodeId) -> Node<K, V> {
        self.order.remove(&mut self.nodes, id);
        self.nodes.take(id)
    }
}

impl<K, V> Nodes<K, V> {
    fn node(&self, id: NodeId) -> &Node<K, V> {
        match &self.slots[id.index()] {
            Slot::Node(node) => node,
            Slot::Free(_) => panic!("a node in use must exist"),
        }
    }

    fn node_mut(&mut self, id: NodeId) -> &mut Node<K, V> {
        match &mut self.slots[id.index()] {
            Slot::Node(node) => node,
            Slot::Free(_) => panic!("a node in use must exist"),
        }
    }

    fn head(&self, digest: Digest) -> usize {
        digest as usize & self.heads.len().wrapping_sub(1)
    }

    /// Compares whole keys, or colliding names could read each other's entries.
    fn find<Q>(&self, digest: Digest, key: &Q) -> Option<NodeId>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let mut at = *self.heads.get(self.head(digest))?;
        while let Some(id) = at {
            let node = self.node(id);
            if node.digest == digest && node.key.borrow() == key {
                return Some(id);
            }
            at = node.chained;
        }
        None
    }

    fn make_room(&mut self, most: usize) -> bool {
        if self.free.is_some() {
            return true;
        }
        let len = self.slots.len();
        if len == self.slots.capacity() {
            let more = len.max(1).min(most - len);
            if self.slots.try_reserve_exact(more).is_err() {
                return false;
            }
        }
        len < self.heads.len() || self.grow_heads()
    }

    fn grow_heads(&mut self) -> bool {
        let len = (self.slots.len() + 1).next_power_of_two();
        let mut heads = Vec::new();
        if heads.try_reserve_exact(len).is_err() {
            return false;
        }
        heads.resize(len, None);
        self.heads = heads.into_boxed_slice();
        self.chain();
        true
    }

    fn keep_first(&mut self, live: usize, room: usize) {
        self.slots.truncate(live);
        self.slots.shrink_to(room);
        self.free = None;
        let mut heads = std::mem::take(&mut self.heads).into_vec();
        heads.truncate(room.next_power_of_two());
        self.heads = heads.into_boxed_slice();
        self.chain();
    }

    fn chain(&mut self) {
        self.heads.fill(None);
        for index in 0..self.slots.len() {
            if let Slot::Node(node) = &mut self.slots[index] {
                let head = node.digest as usize & (self.heads.len() - 1);
                node.chained = self.heads[head].replace(NodeId::of(index));
            }
        }
    }

    fn add(&mut self, key: K, val: V, digest: Digest) -> NodeId {
        let head = self.head(digest);
        let node = Slot::Node(Node {
            key,
            val,
            place: Place::default(),
            chained: self.heads[head],
            digest,
        });
        let id = match self.free {
            Some(id) => {
                let Slot::Free(next) = std::mem::replace(&mut self.slots[id.index()], node) else {
                    panic!("the free list must reach only free places");
                };
                self.free = next;
                id
            }
            None => {
                self.slots.push(node);
                NodeId::of(self.slots.len() - 1)
            }
        };
        self.heads[head] = Some(id);
        id
    }

    /// Panics if the chain is broken: the next lookup would read a freed slot.
    fn take(&mut self, id: NodeId) -> Node<K, V> {
        let Slot::Node(node) =
            std::mem::replace(&mut self.slots[id.index()], Slot::Free(self.free))
        else {
            panic!("a node in use must exist");
        };
        self.free = Some(id);
        let head = self.head(node.digest);
        let mut at = self.heads[head].expect("a node must be in its digest's chain");
        if at == id {
            self.heads[head] = node.chained;
            return node;
        }
        loop {
            let before = self.node_mut(at);
            if before.chained == Some(id) {
                before.chained = node.chained;
                return node;
            }
            at = before
                .chained
                .expect("a node must be in its digest's chain");
        }
    }
}

impl<K, V> Places<NodeId> for Nodes<K, V> {
    fn place(&mut self, id: NodeId) -> &mut Place<NodeId> {
        &mut self.node_mut(id).place
    }

    fn digest(&self, id: NodeId) -> Digest {
        self.node(id).digest
    }
}

#[cfg(test)]
#[path = "../tests/unit/bounded_map.rs"]
mod tests;
