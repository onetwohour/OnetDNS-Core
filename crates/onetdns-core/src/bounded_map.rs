//! S3-FIFO. Links are 32-bit indexes, half the size of pointers.

use std::borrow::Borrow;
use std::collections::{hash_map::RandomState, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, Hash};

type NodeIndex = u32;

/// Above every index that `MAX_CAPACITY` allows.
const NIL: NodeIndex = NodeIndex::MAX;

pub const MAX_CAPACITY: usize = NIL as usize - 1;

type Digest = u32;

const MAX_USES: u8 = 3;

/// So an insert does bounded work however many entries are in use.
const MAX_KEPT_PER_EVICTION: u32 = 16;

/// In these units the largest answer's entry fits a node's sixteen bits.
const UNIT: usize = 64;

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

type HashIndex = HashMap<Digest, NodeIndex, Prehashed>;

/// Both chains run through the node, so collisions need no storage of their own.
struct Node<K, V> {
    key: K,
    val: V,
    prev: NodeIndex,
    next: NodeIndex,
    hash_next: NodeIndex,
    /// In units, at least 1. Fills the padding after the links.
    weight: u16,
    uses: u8,
    main: bool,
}

/// Free places link through themselves.
enum Slot<K, V> {
    Node(Node<K, V>),
    Free(NodeIndex),
}

#[derive(Clone, Copy)]
struct Queue {
    head: NodeIndex,
    tail: NodeIndex,
    len: usize,
    /// Of its nodes together.
    weight: usize,
}

impl Queue {
    const EMPTY: Self = Self {
        head: NIL,
        tail: NIL,
        len: 0,
        weight: 0,
    };
}

/// Digests collide, so lookups compare whole keys.
pub struct BoundedMap<K, V, S = RandomState> {
    cap: usize,
    budget: usize,
    /// A tenth, but at least one entry.
    small_cap: usize,
    /// Also the most one entry may weigh, or a heavy one would push out entries in use.
    small_budget: usize,
    map: HashIndex,
    hash_builder: S,
    nodes: Vec<Slot<K, V>>,
    free: NodeIndex,
    small: Queue,
    main: Queue,
    /// One digest per slot; an empty slot reads as digest 0.
    ghost: Box<[Digest]>,
}

impl<K, V> BoundedMap<K, V> {
    pub const ENTRY_BYTES: usize = size_of::<Slot<K, V>>()
        + crate::memory::map_entry_bytes::<(Digest, NodeIndex)>()
        + size_of::<Digest>();
}

impl<K: Hash + Eq, V> BoundedMap<K, V> {
    /// Panics above `MAX_CAPACITY`: a truncated index would collide with NIL.
    pub fn new(cap: usize) -> Self {
        Self::with_hasher(cap, RandomState::new())
    }
}

impl<K: Hash + Eq, V, S: BuildHasher> BoundedMap<K, V, S> {
    /// Maps from clones of one hasher hash a key alike, as the `_hashed` lookups need.
    pub fn with_hasher(cap: usize, hasher: S) -> Self {
        Self::weighted(cap, cap.saturating_mul(UNIT), hasher)
    }

    pub fn weighted(cap: usize, budget: usize, hasher: S) -> Self {
        let cap = cap.max(1);
        assert!(
            cap <= MAX_CAPACITY,
            "map capacity must be less than u32::MAX"
        );
        // Whole units only, so a budget smaller than one holds nothing.
        let budget = budget / UNIT;
        Self {
            cap,
            budget,
            small_cap: (cap / 10).max(1),
            small_budget: (budget / 10).max(budget / cap).max(budget.min(1)),
            map: HashMap::default(),
            hash_builder: hasher,
            nodes: Vec::new(),
            free: NIL,
            small: Queue::EMPTY,
            main: Queue::EMPTY,
            ghost: Box::default(),
        }
    }

    pub fn len(&self) -> usize {
        self.small.len + self.main.len
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    fn units(&self) -> usize {
        self.small.weight + self.main.weight
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.find_index(key).is_some()
    }

    /// Does not count as a use, so reading for stats changes nothing.
    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        Some(&self.node(idx).val)
    }

    /// Does not count as a use, or background work would keep entries nobody asks for.
    pub fn peek_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        Some(&mut self.node_mut(idx).val)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.nodes.iter().filter_map(|slot| match slot {
            Slot::Node(node) => Some((&node.key, &node.val)),
            Slot::Free(_) => None,
        })
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.nodes.clear();
        self.free = NIL;
        self.small = Queue::EMPTY;
        self.main = Queue::EMPTY;
        self.ghost.fill(0);
    }

    #[inline]
    fn key_hash<Q: Hash + ?Sized>(&self, key: &Q) -> Digest {
        self.hash_builder.hash_one(key) as Digest
    }

    fn find_index<Q>(&self, key: &Q) -> Option<NodeIndex>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.key_hash(key);
        self.find_index_with_hash(hash, key)
    }

    /// Compares whole keys, or colliding names could read each other's entries.
    fn find_index_with_hash<Q>(&self, hash: Digest, key: &Q) -> Option<NodeIndex>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let mut index = *self.map.get(&hash)?;
        while index != NIL {
            let node = self.node(index);
            if <K as Borrow<Q>>::borrow(&node.key) == key {
                return Some(index);
            }
            index = node.hash_next;
        }
        None
    }

    #[inline]
    fn node(&self, idx: NodeIndex) -> &Node<K, V> {
        let Slot::Node(node) = &self.nodes[idx as usize] else {
            panic!("Active map node must exist");
        };
        node
    }

    #[inline]
    fn node_mut(&mut self, idx: NodeIndex) -> &mut Node<K, V> {
        let Slot::Node(node) = &mut self.nodes[idx as usize] else {
            panic!("Active map node must exist");
        };
        node
    }

    fn queue_mut(&mut self, main: bool) -> &mut Queue {
        if main {
            &mut self.main
        } else {
            &mut self.small
        }
    }

    fn unlink(&mut self, idx: NodeIndex) {
        let (prev, next, main, weight) = {
            let n = self.node(idx);
            (n.prev, n.next, n.main, n.weight)
        };
        if prev != NIL {
            self.node_mut(prev).next = next;
        } else {
            self.queue_mut(main).head = next;
        }
        if next != NIL {
            self.node_mut(next).prev = prev;
        } else {
            self.queue_mut(main).tail = prev;
        }
        let queue = self.queue_mut(main);
        queue.len -= 1;
        queue.weight -= usize::from(weight);
    }

    fn push_head(&mut self, idx: NodeIndex, main: bool) {
        let old_head = self.queue_mut(main).head;
        let node = self.node_mut(idx);
        node.prev = NIL;
        node.next = old_head;
        node.main = main;
        let weight = usize::from(node.weight);
        if old_head != NIL {
            self.node_mut(old_head).prev = idx;
        }
        let queue = self.queue_mut(main);
        queue.head = idx;
        if queue.tail == NIL {
            queue.tail = idx;
        }
        queue.len += 1;
        queue.weight += weight;
    }

    /// Writes only while the count can grow, so a hot key's cache line stays shared.
    fn use_node(&mut self, idx: NodeIndex) -> &mut Node<K, V> {
        let node = self.node_mut(idx);
        if node.uses < MAX_USES {
            node.uses += 1;
        }
        node
    }

    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        Some(&self.use_node(idx).val)
    }

    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        Some(&mut self.use_node(idx).val)
    }

    /// Any other value only makes the lookup miss.
    pub fn get_hashed<Q>(&mut self, hash: u64, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let idx = self.find_index_with_hash(hash as Digest, key)?;
        Some(&self.use_node(idx).val)
    }

    pub fn get_mut_hashed<Q>(&mut self, hash: u64, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let idx = self.find_index_with_hash(hash as Digest, key)?;
        Some(&mut self.use_node(idx).val)
    }

    pub fn put(&mut self, key: K, val: V) {
        self.put_weighted(key, val, UNIT);
    }

    /// Without memory nothing is inserted: a panic here would kill the server.
    pub fn put_weighted(&mut self, key: K, val: V, bytes: usize) {
        self.put_weighted_with(key, val, bytes, |_, _| false, |_, _| {});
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
        let hash = self.key_hash(&key);
        let existing = self.find_index_with_hash(hash, &key);
        let Some(weight) = self.charge(bytes) else {
            if let Some(idx) = existing {
                let old = self.remove_index(idx, hash);
                gone(old.key, old.val);
            }
            gone(key, val);
            return;
        };
        if let Some(idx) = existing {
            self.overwrite(idx, key, val, weight, used, gone);
            return;
        }
        // Before evicting, so the eviction this insert causes cannot overwrite the key's own slot.
        let main = self.recall(hash);
        while self.len() >= self.cap || self.units() + usize::from(weight) > self.budget {
            let Some((old_key, old_val)) = self.evict_with(&mut used) else {
                break;
            };
            gone(old_key, old_val);
        }

        if self.try_grow_one().is_err() {
            if let Some((old_key, old_val)) = self.evict_with(&mut used) {
                gone(old_key, old_val);
            }
            if !self.has_room() {
                gone(key, val);
                return;
            }
        }
        let hash_next = self.map.get(&hash).copied().unwrap_or(NIL);
        let node = Slot::Node(Node {
            key,
            val,
            prev: NIL,
            next: NIL,
            hash_next,
            weight,
            uses: 0,
            main,
        });
        let idx = if self.free == NIL {
            let index = NodeIndex::try_from(self.nodes.len())
                .expect("Map node index must fit the u32 range checked at construction");
            self.nodes.push(node);
            index
        } else {
            let index = self.free;
            let Slot::Free(next) = std::mem::replace(&mut self.nodes[index as usize], node) else {
                panic!("Map free list must reach only free places");
            };
            self.free = next;
            index
        };
        self.map.insert(hash, idx);
        self.push_head(idx, main);
    }

    fn charge(&self, bytes: usize) -> Option<u16> {
        let units = u16::try_from(bytes.div_ceil(UNIT).max(1)).ok()?;
        (usize::from(units) <= self.small_budget).then_some(units)
    }

    /// May evict this entry too.
    fn overwrite(
        &mut self,
        idx: NodeIndex,
        key: K,
        val: V,
        weight: u16,
        mut used: impl FnMut(&K, &V) -> bool,
        mut gone: impl FnMut(K, V),
    ) {
        let node = self.use_node(idx);
        let old_key = std::mem::replace(&mut node.key, key);
        let old_val = std::mem::replace(&mut node.val, val);
        let old = std::mem::replace(&mut node.weight, weight);
        let main = node.main;
        gone(old_key, old_val);
        let queue = self.queue_mut(main);
        queue.weight = queue.weight - usize::from(old) + usize::from(weight);
        while self.units() > self.budget {
            let Some((old_key, old_val)) = self.evict_with(&mut used) else {
                break;
            };
            gone(old_key, old_val);
        }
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
        let hash = hash as Digest;
        let idx = self.find_index_with_hash(hash, key)?;
        Some(self.remove_index(idx, hash).val)
    }

    pub fn evict(&mut self) -> Option<(K, V)> {
        self.evict_with(|_, _| false)
    }

    /// `used` tells of uses the map does not see, such as reads that skip its lock.
    pub fn evict_with(&mut self, mut used: impl FnMut(&K, &V) -> bool) -> Option<(K, V)> {
        let mut kept = 0;
        loop {
            // At either share, so the main queue keeps nine tenths of whichever limit binds.
            let at_share =
                self.small.len >= self.small_cap || self.small.weight >= self.small_budget;
            let from_small = self.small.len > 0 && (at_share || self.main.len == 0);
            let tail = if from_small {
                self.small.tail
            } else {
                self.main.tail
            };
            if tail == NIL {
                return None;
            }
            if kept < MAX_KEPT_PER_EVICTION {
                let node = self.node(tail);
                let uses = match node.uses {
                    0 => u8::from(used(&node.key, &node.val)),
                    uses => uses,
                };
                if uses > 0 {
                    self.node_mut(tail).uses = if from_small { uses } else { uses - 1 };
                    kept += 1;
                    self.unlink(tail);
                    self.push_head(tail, true);
                    continue;
                }
            }
            let hash = self.key_hash(&self.node(tail).key);
            if from_small {
                self.remember(hash);
            }
            let node = self.remove_index(tail, hash);
            return Some((node.key, node.val));
        }
    }

    pub fn retain<F>(&mut self, mut keep: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        for slot in 0..self.nodes.len() {
            let kept = match &mut self.nodes[slot] {
                Slot::Node(node) => keep(&node.key, &mut node.val),
                Slot::Free(_) => continue,
            };
            if !kept {
                let index = NodeIndex::try_from(slot)
                    .expect("Map node index must fit the u32 range checked at construction");
                let hash = self.key_hash(&self.node(index).key);
                self.remove_index(index, hash);
            }
        }
    }

    /// Panics if the chain is broken: the next lookup would read a freed slot.
    fn remove_index(&mut self, index: NodeIndex, hash: Digest) -> Node<K, V> {
        let hash_next = self.node(index).hash_next;
        let head = self
            .map
            .get_mut(&hash)
            .expect("Map hash chain head must exist");
        if *head == index {
            if hash_next == NIL {
                self.map.remove(&hash);
            } else {
                // Not insert, which reserves room first: removing must not allocate.
                *head = hash_next;
            }
        } else {
            let mut previous = *head;
            loop {
                let next = self.node(previous).hash_next;
                assert!(next != NIL, "Map hash collision chain is broken");
                if next == index {
                    self.node_mut(previous).hash_next = hash_next;
                    break;
                }
                previous = next;
            }
        }
        self.unlink(index);
        let Slot::Node(node) =
            std::mem::replace(&mut self.nodes[index as usize], Slot::Free(self.free))
        else {
            panic!("Map node to remove must exist");
        };
        self.free = index;
        node
    }

    /// Multiply-shift, without a division.
    fn ghost_slot(&self, digest: Digest) -> usize {
        ((u64::from(digest) * self.ghost.len() as u64) >> 32) as usize
    }

    fn remember(&mut self, digest: Digest) {
        if self.ghost.is_empty() {
            let len = (self.cap - (self.cap / 10).max(1)).max(1);
            let mut ghost = Vec::new();
            if ghost.try_reserve_exact(len).is_err() {
                return;
            }
            ghost.resize(len, 0);
            self.ghost = ghost.into_boxed_slice();
        }
        let slot = self.ghost_slot(digest);
        self.ghost[slot] = digest;
    }

    fn recall(&mut self, digest: Digest) -> bool {
        if self.ghost.is_empty() {
            return false;
        }
        let slot = self.ghost_slot(digest);
        let remembered = self.ghost[slot] == digest;
        if remembered {
            self.ghost[slot] = 0;
        }
        remembered
    }

    /// The index's insert reserves room even for a digest it holds.
    fn has_room(&self) -> bool {
        (self.free != NIL || self.nodes.len() < self.nodes.capacity())
            && self.map.len() < self.map.capacity()
    }

    fn try_grow_one(&mut self) -> Result<(), ()> {
        if self.free == NIL && self.nodes.len() == self.nodes.capacity() {
            let len = self.nodes.len();
            self.nodes
                .try_reserve_exact(len.max(1).min(self.cap - len))
                .map_err(|_| ())?;
        }
        if self.map.len() == self.map.capacity() {
            self.map.try_reserve(1).map_err(|_| ())?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/bounded_map.rs"]
mod tests;
