//! Bounded map with S3-FIFO eviction, the storage behind the response cache, rate-limit counters,
//! and the other caches sized by entry count, and by memory where values vary in size. A hit only
//! counts a use in its node; queues change only on insert and eviction. Nodes live in an arena (Vec)
//! linked by 32-bit indexes instead of pointers, which halves the per-node link cost that dominates
//! resident memory once a cache holds millions of entries.

use std::borrow::Borrow;
use std::collections::{hash_map::RandomState, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, Hash};

type NodeIndex = u32;

/// Empty link. new keeps the capacity below this, so it never collides with an index.
const NIL: NodeIndex = NodeIndex::MAX;

/// The most entries one map holds.
pub const MAX_CAPACITY: usize = NIL as usize - 1;

type Digest = u32;

/// Uses counted per entry, each worth one more round in the main queue.
const MAX_USES: u8 = 3;

/// Entries one eviction may keep before it evicts regardless, so an insert does bounded work however
/// many entries are in use.
const MAX_KEPT_PER_EVICTION: u32 = 16;

/// Weights count memory in units of this many bytes, so the heaviest entry a 65,535-byte answer can
/// build fits the sixteen bits a node keeps, which hold at most 4,194,240 bytes.
const UNIT: usize = 64;

pub(crate) use identity::IdentityHasher;

/// Private so nothing outside the crate can name it and hash keys it does not seed.
mod identity {
    use std::hash::Hasher;

    /// Passes an already computed hash through: the seeded hasher hashes each key once, and the index
    /// map uses the result as is.
    ///
    /// write_u32 multiplies by the golden-ratio constant. A raw 32-bit digest leaves the top bits zero,
    /// so the top 7 bits std's map keeps as its control byte would all be equal and collisions would
    /// pile up.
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

/// Digest to the head of its collision chain.
type HashIndex = HashMap<Digest, NodeIndex, BuildHasherDefault<IdentityHasher>>;

/// prev/next link the node's queue from newer to older; hash_next links nodes with the same digest.
/// Both chains run through the node, so collisions need no separate storage.
struct Node<K, V> {
    key: K,
    val: V,
    prev: NodeIndex,
    next: NodeIndex,
    hash_next: NodeIndex,
    /// In units, at least 1. Sixteen bits fill the padding after the links, so weighing costs no
    /// memory.
    weight: u16,
    uses: u8,
    main: bool,
}

/// A place in the arena. Free places link into a list through themselves, so freeing takes no
/// memory beyond the arena.
enum Slot<K, V> {
    Node(Node<K, V>),
    /// The next free place, or NIL.
    Free(NodeIndex),
}

/// head is the newest node and tail the oldest; both are NIL or active nodes.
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

/// New keys enter the small queue. When it evicts, a key used since it entered moves to the main
/// queue, and any other leaves its digest in the ghost; a key that returns while the ghost still
/// holds its digest enters the main queue directly. The main queue keeps an entry one more round
/// per use. Keys seen once therefore churn the small queue without pushing out the keys in use.
///
/// Digests are 32 bits, so collisions do happen; lookups walk the chain comparing full keys.
/// Trusting the digest alone would let two names share one cache entry.
///
/// The arena never holds more than `cap` places, and every place the free list reaches is
/// `Slot::Free`.
pub struct BoundedMap<K, V> {
    cap: usize,
    /// What the entries may weigh together, in units.
    budget: usize,
    /// The small queue's share of the count: a tenth, but at least one entry.
    small_cap: usize,
    /// Its share of the budget, in units: a tenth, but never less than the budget divided by the
    /// count, rounded down, just as `small_cap` is at least one entry. It is also the most one
    /// entry may weigh, though a node holds no more than 65,535 units: room for a heavier one would
    /// come out of the main queue, from entries in use.
    small_budget: usize,
    map: HashIndex,
    hash_builder: RandomState,
    nodes: Vec<Slot<K, V>>,
    /// The first free place, or NIL.
    free: NodeIndex,
    small: Queue,
    main: Queue,
    /// Digests of keys recently evicted from the small queue, one per slot; empty until the first
    /// such eviction. An empty slot reads as digest 0, so a key with that digest skips the small
    /// queue.
    ghost: Box<[Digest]>,
}

impl<K, V> BoundedMap<K, V> {
    /// The most one entry takes in the map's own arrays: its place in the arena, the index's slots
    /// for it, and its ghost slot. Memory its key or value points to is extra.
    pub const ENTRY_BYTES: usize = size_of::<Slot<K, V>>()
        + crate::memory::map_entry_bytes::<(Digest, NodeIndex)>()
        + size_of::<Digest>();
}

impl<K: Hash + Eq, V> BoundedMap<K, V> {
    /// `cap` 0 becomes 1. Panics above [`MAX_CAPACITY`]: silently truncating a bad setting would
    /// make link indexes collide with NIL and corrupt the queues.
    pub fn new(cap: usize) -> Self {
        Self::with_hasher(cap, RandomState::new())
    }

    /// Maps built from clones of one hasher hash a key alike, so a caller that picks among them by
    /// `hasher.hash_one(key)` can pass that hash on to the `_hashed` lookups.
    pub fn with_hasher(cap: usize, hasher: RandomState) -> Self {
        Self::weighted(cap, cap.saturating_mul(UNIT), hasher)
    }

    /// `with_hasher` for values of varying size: the entries also hold at most `budget` bytes
    /// together, each charged what `put_weighted` gave it. Nothing is allocated until entries
    /// arrive, so a map sized for a busy server costs an idle one nothing.
    pub fn weighted(cap: usize, budget: usize, hasher: RandomState) -> Self {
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

    /// Past this, `put` evicts.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Of the entries together, in units.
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

    /// Does not count as a use, for stats and diagnostics where reading must not change what is
    /// evicted.
    pub fn peek<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        Some(&self.node(idx).val)
    }

    /// Does not count as a use. Background tasks use it to edit entries; counting would keep entries
    /// nobody asks for from being evicted.
    pub fn peek_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        Some(&mut self.node_mut(idx).val)
    }

    /// In no particular order, and without counting as a use.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.nodes.iter().filter_map(|slot| match slot {
            Slot::Node(node) => Some((&node.key, &node.val)),
            Slot::Free(_) => None,
        })
    }

    /// Keeps the arena and ghost allocations so a reload does not allocate again.
    pub fn clear(&mut self) {
        self.map.clear();
        self.nodes.clear();
        self.free = NIL;
        self.small = Queue::EMPTY;
        self.main = Queue::EMPTY;
        self.ghost.fill(0);
    }

    /// Seeded, so inputs cannot be chosen to collide. Truncates the 64-bit hash to 32 bits; the
    /// chain walk and full key comparison handle collisions.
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

    /// Takes a digest already computed, so insert and remove do not hash twice. Compares the full
    /// key even when digests match; skipping that lets two colliding names read each other's cache
    /// entries.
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

    /// Panics on an inactive index: indexes are made only internally, so an inactive one means the
    /// structure is already corrupt.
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

    /// Also moves its queue's head or tail when the node is at an end.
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

    /// The node must already be unlinked.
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

    /// Writes the node only while the count can still grow, so repeated hits on a hot key leave
    /// its cache line shared between cores.
    fn use_node(&mut self, idx: NodeIndex) -> &mut Node<K, V> {
        let node = self.node_mut(idx);
        if node.uses < MAX_USES {
            node.uses += 1;
        }
        node
    }

    /// Counts a use.
    pub fn get<Q>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        Some(&self.use_node(idx).val)
    }

    /// Counts a use.
    pub fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let idx = self.find_index(key)?;
        Some(&mut self.use_node(idx).val)
    }

    /// `get` with `hash_one(key)` from this map's hasher already computed. Any other value only
    /// makes the lookup miss: it still compares the full key.
    pub fn get_hashed<Q>(&mut self, hash: u64, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let idx = self.find_index_with_hash(hash as Digest, key)?;
        Some(&self.use_node(idx).val)
    }

    /// `get_mut` with the hash already computed, as for `get_hashed`.
    pub fn get_mut_hashed<Q>(&mut self, hash: u64, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let idx = self.find_index_with_hash(hash as Digest, key)?;
        Some(&mut self.use_node(idx).val)
    }

    /// `put_weighted` charging one unit, the least an entry is charged, so a map from `with_hasher`
    /// is bounded by its count alone.
    pub fn put(&mut self, key: K, val: V) {
        self.put_weighted(key, val, UNIT);
    }

    /// Inserts, or overwrites and counts a use, charging the value `bytes` of memory. It evicts
    /// until the entry fits the count and the budget; if growing the arena or the index then fails
    /// to allocate, it evicts once more to make room. With still no room it returns without
    /// inserting: a missed cache insert is not a correctness problem, but panicking under memory
    /// pressure kills the server. A value whose bytes, rounded up to whole 64-byte units, outweigh
    /// the small queue's share or the 4,194,240 bytes a node holds is not stored, and the key's old
    /// value is removed with it.
    pub fn put_weighted(&mut self, key: K, val: V, bytes: usize) {
        self.put_weighted_with(key, val, bytes, |_, _| false, |_, _| {});
    }

    /// `put_weighted` for a caller that also keeps the entries elsewhere, such as for reads that
    /// skip its lock. `used` counts the uses that caller sees, as in `evict_with`, and `gone`
    /// receives every entry that leaves the map, and the new one when it is not stored. Overwriting
    /// stores the new key as well, so the entry it replaces leaves with its own key: a key may hold
    /// what readers of the entry need.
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

    /// The weight of `bytes` of memory, or None for a value too heavy to store.
    fn charge(&self, bytes: usize) -> Option<u16> {
        let units = u16::try_from(bytes.div_ceil(UNIT).max(1)).ok()?;
        (usize::from(units) <= self.small_budget).then_some(units)
    }

    /// Evicts others while the new weight puts the entries over budget, which may evict this entry
    /// too.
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
        let hash = self.key_hash(key);
        let idx = self.find_index_with_hash(hash, key)?;
        Some(self.remove_index(idx, hash).val)
    }

    /// Removes the entry `put` would evict next and returns it.
    pub fn evict(&mut self) -> Option<(K, V)> {
        self.evict_with(|_, _| false)
    }

    /// `evict` for a caller that sees uses the map does not, such as reads that skip its lock.
    /// `used` runs on candidates with no use counted, and true counts one, under the same bound on
    /// entries kept per eviction.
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

    /// Removes every entry for which `keep` returns false, without changing the order or use counts
    /// of the rest. `keep` runs once per entry, in no particular order.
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

    /// Unlinks the node from both chains, frees its slot, and returns the node. A node left in the
    /// collision chain would leave a link to a freed slot for the next lookup to read; a broken
    /// chain cannot be repaired, so this panics.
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

    /// Multiply-shift maps the seeded digest onto the slots without a division.
    fn ghost_slot(&self, digest: Digest) -> usize {
        ((u64::from(digest) * self.ghost.len() as u64) >> 32) as usize
    }

    /// Allocates the ghost on first use, so a map that never fills pays nothing for it; if that
    /// allocation fails the key is just not remembered.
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

    /// Whether one more entry fits without allocating. The index needs room even for a digest it
    /// holds already, since its insert reserves room first.
    fn has_room(&self) -> bool {
        (self.free != NIL || self.nodes.len() < self.nodes.capacity())
            && self.map.len() < self.map.capacity()
    }

    /// Makes room for one more entry; a no-op while there is room. The arena doubles, but never
    /// past `cap`. Grows with try_reserve, so running out of memory is an Err, which the caller
    /// answers by evicting.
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
mod tests {
    use super::*;
    use std::collections::{HashMap as ReferenceMap, HashSet, VecDeque};
    use std::hash::Hasher;

    #[derive(Debug, PartialEq, Eq)]
    struct NonCloneKey(u32);

    impl Hash for NonCloneKey {
        fn hash<H: Hasher>(&self, state: &mut H) {
            self.0.hash(state);
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct CollidingKey(u32);

    impl Hash for CollidingKey {
        fn hash<H: Hasher>(&self, state: &mut H) {
            0u8.hash(state);
        }
    }

    #[test]
    fn index_hasher_spreads_into_the_control_byte() {
        let mut seen = std::collections::HashSet::new();
        for value in 0..256u32 {
            let mut hasher = IdentityHasher::default();
            value.hash(&mut hasher);
            seen.insert((hasher.finish() >> 57) as u8);
        }
        assert!(
            seen.len() >= 64,
            "상위 7비트가 {}가지뿐입니다. 인덱스 키 확산이 빠졌습니다",
            seen.len()
        );
    }

    #[test]
    fn basic_get_put() {
        let mut m: BoundedMap<u32, u32> = BoundedMap::new(2);
        m.put(1, 10);
        m.put(2, 20);
        assert_eq!(m.get(&1), Some(&10));
        assert_eq!(m.get(&2), Some(&20));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn iter_skips_freed_slots() {
        let mut m: BoundedMap<u32, u32> = BoundedMap::new(3);
        m.put(1, 10);
        m.put(2, 20);
        m.put(3, 30);
        m.pop(&2);
        m.put(4, 40);
        m.put(5, 50);
        let mut seen: Vec<_> = m.iter().map(|(k, v)| (*k, *v)).collect();
        seen.sort_unstable();
        assert_eq!(seen, [(3, 30), (4, 40), (5, 50)]);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    /// Larger indexes, or a free link beside the node, would cost more memory per entry.
    fn node_links_stay_compact() {
        assert_eq!(
            size_of::<Slot<Box<[u8]>, [u8; 16]>>(),
            48,
            "노드 링크나 불변 키 헤더, 빈 자리 링크가 다시 넓어졌습니다"
        );
    }

    #[test]
    #[should_panic(expected = "map capacity must be less than u32::MAX")]
    fn rejects_capacity_that_cannot_be_indexed() {
        let _ = BoundedMap::<u8, u8>::new(u32::MAX as usize);
    }

    #[test]
    fn owned_vec_keys_support_borrowed_slice_lookup() {
        let mut map: BoundedMap<Vec<u8>, u32> = BoundedMap::new(2);
        map.put(vec![1, 2, 3], 7);

        assert_eq!(map.get([1, 2, 3].as_slice()), Some(&7));
        assert!(map.contains_key([1, 2, 3].as_slice()));
        assert_eq!(map.pop([1, 2, 3].as_slice()), Some(7));
    }

    #[test]
    fn keys_seen_once_do_not_push_out_keys_in_use() {
        let mut m = BoundedMap::new(10);
        for key in 0..10u32 {
            m.put(key, key);
        }
        for key in 0..5u32 {
            m.get(&key);
        }
        for key in 100..1_000u32 {
            m.put(key, key);
        }
        for key in 0..5u32 {
            assert!(
                m.contains_key(&key),
                "한 번만 온 키가 쏟아져도 쓰던 키 {key}는 남아야 합니다"
            );
        }
        assert_eq!(m.len(), 10);
    }

    #[test]
    fn a_key_back_soon_after_eviction_skips_the_small_queue() {
        let mut m = BoundedMap::new(4);
        for key in 1..=5u32 {
            m.put(key, key);
        }
        assert!(!m.contains_key(&1));
        m.put(1, 1);
        for key in 6..100u32 {
            m.put(key, key);
        }
        assert!(
            m.contains_key(&1),
            "방금 밀려났다 돌아온 키는 main 큐로 들어가 한 번만 온 키들보다 오래 남아야 합니다"
        );
    }

    #[test]
    fn one_eviction_keeps_a_bounded_number_of_entries() {
        let mut m = BoundedMap::new(100);
        for key in 0..100u32 {
            m.put(key, key);
            m.get(&key);
        }
        m.put(1_000, 1_000);
        let bound = MAX_KEPT_PER_EVICTION;
        assert!(
            !m.contains_key(&bound),
            "쓴 항목을 {bound}개 남긴 뒤에는 다음 항목을 내보내야 합니다"
        );
        assert!((0..bound).all(|key| m.contains_key(&key)));
        assert_eq!(m.len(), 100);
    }

    #[test]
    fn hashed_lookups_share_a_hasher_and_a_wrong_hash_only_misses() {
        let hasher = RandomState::new();
        let mut first = BoundedMap::with_hasher(4, hasher.clone());
        let mut second = BoundedMap::with_hasher(4, hasher.clone());
        first.put(vec![1u8, 2], 10);
        second.put(vec![1u8, 2], 20);
        let hash = hasher.hash_one([1u8, 2].as_slice());
        assert_eq!(first.get_hashed(hash, [1u8, 2].as_slice()), Some(&10));
        assert_eq!(
            second.get_mut_hashed(hash, [1u8, 2].as_slice()),
            Some(&mut 20)
        );
        assert_eq!(
            first.get_hashed(hash ^ 1, [1u8, 2].as_slice()),
            None,
            "다른 해시로는 찾지 못할 뿐 다른 항목을 돌려주면 안 됩니다"
        );
        assert_eq!(first.len(), 1);
    }

    #[test]
    fn pop_returns_value() {
        let mut m: BoundedMap<u32, String> = BoundedMap::new(4);
        m.put(1, "a".into());
        assert_eq!(m.pop(&1), Some("a".into()));
        assert_eq!(m.pop(&1), None);
        assert!(m.is_empty());
    }

    #[test]
    fn evict_takes_the_oldest_unused_entry() {
        let mut m = BoundedMap::new(3);
        m.put(1, 10);
        m.put(2, 20);
        m.put(3, 30);
        assert_eq!(m.get(&1), Some(&10));

        assert_eq!(m.evict(), Some((2, 20)));
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(&2), None);
    }

    #[test]
    fn update_existing() {
        let mut m: BoundedMap<u32, u32> = BoundedMap::new(2);
        m.put(1, 10);
        m.put(1, 11);
        assert_eq!(m.get(&1), Some(&11));
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn slot_reuse_after_evict() {
        let mut m: BoundedMap<u32, u32> = BoundedMap::new(2);
        for i in 0..10 {
            m.put(i, i * 10);
        }

        assert_eq!(m.len(), 2);
        assert_eq!(m.get(&9), Some(&90));
        assert_eq!(m.get(&8), Some(&80));
        assert_eq!(m.get(&0), None);
    }

    #[test]
    fn evict_with_counts_uses_the_map_did_not_see() {
        let mut map = BoundedMap::new(8);
        for key in 0..8 {
            map.put(key, ());
        }
        assert_eq!(
            map.evict_with(|key, _| *key == 0).map(|(key, _)| key),
            Some(1)
        );
        assert!(map.contains_key(&0));

        let mut map = BoundedMap::new(40);
        for key in 0..40 {
            map.put(key, ());
        }
        assert!(
            map.evict_with(|_, _| true).is_some(),
            "모두 쓰였다고 해도 한 번에 지키는 수에는 상한이 있어야 합니다"
        );
        assert_eq!(map.len(), 39);
    }

    #[test]
    fn get_mut_counts_a_use() {
        let mut m = BoundedMap::new(2);
        m.put(1, 10);
        m.put(2, 20);
        *m.get_mut(&1).unwrap() = 11;
        m.put(3, 30);
        assert_eq!(m.get(&1), Some(&11));
        assert_eq!(m.get(&2), None);
    }

    #[test]
    fn keys_do_not_need_clone() {
        let mut map = BoundedMap::new(2);
        map.put(NonCloneKey(1), 10);
        map.put(NonCloneKey(2), 20);

        assert_eq!(map.get(&NonCloneKey(1)), Some(&10));
        assert_eq!(map.evict(), Some((NonCloneKey(2), 20)));
    }

    #[test]
    /// Mixing them up would serve another name's answer.
    fn hash_collisions_keep_keys_distinct_through_eviction() {
        let mut map = BoundedMap::new(3);
        map.put(CollidingKey(1), 10);
        map.put(CollidingKey(2), 20);
        map.put(CollidingKey(3), 30);
        assert_eq!(map.get(&CollidingKey(2)), Some(&20));
        assert_eq!(map.pop(&CollidingKey(1)), Some(10));
        map.put(CollidingKey(4), 40);
        map.put(CollidingKey(5), 50);

        assert_eq!(map.get(&CollidingKey(3)), None);
        assert_eq!(map.peek(&CollidingKey(2)), Some(&20));
        assert_eq!(map.peek(&CollidingKey(4)), Some(&40));
        assert_eq!(map.peek(&CollidingKey(5)), Some(&50));
        assert_eq!(map.evict(), Some((CollidingKey(4), 40)));
        assert_eq!(map.evict(), Some((CollidingKey(5), 50)));
        assert_eq!(map.evict(), Some((CollidingKey(2), 20)));
        assert_eq!(map.evict(), None);
    }

    /// The same policy over plain collections, using the map's own digests for the ghost. Entries
    /// hold their value, use count, and weight.
    struct Reference {
        cap: usize,
        budget: usize,
        small_cap: usize,
        small_budget: usize,
        small: VecDeque<u16>,
        main: VecDeque<u16>,
        entries: ReferenceMap<u16, (u32, u8, u16)>,
        ghost: Option<Vec<Digest>>,
    }

    impl Reference {
        fn new(cap: usize, budget: usize) -> Self {
            Self {
                cap,
                budget,
                small_cap: (cap / 10).max(1),
                small_budget: (budget / 10).max(budget / cap).max(1),
                small: VecDeque::new(),
                main: VecDeque::new(),
                entries: ReferenceMap::new(),
                ghost: None,
            }
        }

        fn slot(ghost: &[Digest], digest: Digest) -> usize {
            ((u64::from(digest) * ghost.len() as u64) >> 32) as usize
        }

        fn weight_of(&self, queue: &VecDeque<u16>) -> usize {
            queue
                .iter()
                .map(|key| usize::from(self.entries[key].2))
                .sum()
        }

        fn weight(&self) -> usize {
            self.entries
                .values()
                .map(|entry| usize::from(entry.2))
                .sum()
        }

        fn use_key(&mut self, key: u16) -> Option<u32> {
            let (value, uses, _) = self.entries.get_mut(&key)?;
            *uses = (*uses + 1).min(MAX_USES);
            Some(*value)
        }

        fn put(&mut self, key: u16, value: u32, weight: u16, digest_of: &dyn Fn(u16) -> Digest) {
            let weight = weight.max(1);
            let digest = digest_of(key);
            if self.use_key(key).is_some() {
                if usize::from(weight) > self.small_budget {
                    self.pop(key);
                    return;
                }
                let entry = self.entries.get_mut(&key).unwrap();
                (entry.0, entry.2) = (value, weight);
                while self.weight() > self.budget && self.evict(digest_of).is_some() {}
                return;
            }
            if usize::from(weight) > self.small_budget {
                return;
            }
            let main = match &mut self.ghost {
                Some(ghost) => {
                    let slot = Self::slot(ghost, digest);
                    let remembered = ghost[slot] == digest;
                    if remembered {
                        ghost[slot] = 0;
                    }
                    remembered
                }
                None => false,
            };
            while self.entries.len() >= self.cap
                || self.weight() + usize::from(weight) > self.budget
            {
                if self.evict(digest_of).is_none() {
                    break;
                }
            }
            self.entries.insert(key, (value, 0, weight));
            if main {
                self.main.push_front(key);
            } else {
                self.small.push_front(key);
            }
        }

        fn evict(&mut self, digest_of: &dyn Fn(u16) -> Digest) -> Option<(u16, u32)> {
            let mut kept = 0;
            loop {
                let at_share = self.small.len() >= self.small_cap
                    || self.weight_of(&self.small) >= self.small_budget;
                let from_small = !self.small.is_empty() && (at_share || self.main.is_empty());
                let queue = if from_small {
                    &mut self.small
                } else {
                    &mut self.main
                };
                let key = queue.pop_back()?;
                let uses = &mut self.entries.get_mut(&key).unwrap().1;
                if kept < MAX_KEPT_PER_EVICTION && *uses > 0 {
                    if !from_small {
                        *uses -= 1;
                    }
                    kept += 1;
                    self.main.push_front(key);
                    continue;
                }
                if from_small {
                    let cap = (self.cap - (self.cap / 10).max(1)).max(1);
                    let ghost = self.ghost.get_or_insert_with(|| vec![0; cap]);
                    let digest = digest_of(key);
                    let slot = Self::slot(ghost, digest);
                    ghost[slot] = digest;
                }
                return Some((key, self.entries.remove(&key).unwrap().0));
            }
        }

        fn pop(&mut self, key: u16) -> Option<u32> {
            let (value, _, _) = self.entries.remove(&key)?;
            self.small.retain(|candidate| *candidate != key);
            self.main.retain(|candidate| *candidate != key);
            Some(value)
        }
    }

    #[test]
    fn randomized_operations_match_reference_model() {
        // Count, budget, and the heaviest weight put; with weight 1 the budget never binds.
        let shapes = [
            (1usize, 1usize, 1u16),
            (2, 2, 1),
            (8, 8, 1),
            (40, 40, 1),
            (8, 40, 6),
            (40, 120, 14),
            (40, 400, 50),
        ];
        for (capacity, budget, heaviest) in shapes {
            let mut map = BoundedMap::weighted(capacity, budget * UNIT, RandomState::new());
            let mut reference = Reference::new(capacity, budget);
            let mut state = 0x6a09_e667_f3bc_c909u64;

            for step in 0..20_000u32 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let key = ((state >> 32) as u16) & 63;
                let weight = 1 + (state >> 48) as u16 % heaviest;
                // Any size within the weight's last unit rounds up to the weight.
                let bytes = usize::from(weight - 1) * UNIT + 1 + (state >> 16) as usize % UNIT;
                match state & 15 {
                    0..=6 => {
                        reference.put(key, step, weight, &|key| map.key_hash(&key));
                        if heaviest == 1 {
                            map.put(key, step);
                        } else {
                            map.put_weighted(key, step, bytes);
                        }
                    }
                    7..=10 => {
                        assert_eq!(map.get(&key).copied(), reference.use_key(key));
                    }
                    11..=12 => {
                        assert_eq!(map.pop(&key), reference.pop(key));
                    }
                    13 => {
                        let expected = reference.evict(&|key| map.key_hash(&key));
                        assert_eq!(map.evict(), expected);
                    }
                    14 if step % 257 == 0 => {
                        map.clear();
                        reference.small.clear();
                        reference.main.clear();
                        reference.entries.clear();
                        if let Some(ghost) = &mut reference.ghost {
                            ghost.fill(0);
                        }
                    }
                    14 if step % 7 == 0 => {
                        // Survivors change only in value; order and use counts stay the same.
                        let keep = |key: u16| (u32::from(key) ^ step) % 4 != 0;
                        map.retain(|key, value| {
                            *value = value.wrapping_add(1);
                            keep(*key)
                        });
                        reference.entries.retain(|key, (value, _, _)| {
                            *value = value.wrapping_add(1);
                            keep(*key)
                        });
                        let entries = &reference.entries;
                        reference.small.retain(|key| entries.contains_key(key));
                        reference.main.retain(|key| entries.contains_key(key));
                    }
                    15 => {
                        // Editing must not count as a use, or a later eviction would keep this key.
                        if let Some(value) = map.peek_mut(&key) {
                            *value = step;
                        }
                        if let Some((value, _, _)) = reference.entries.get_mut(&key) {
                            *value = step;
                        }
                    }
                    _ => {}
                }

                assert_eq!(map.len(), reference.entries.len());
                assert_eq!(map.small.len, reference.small.len());
                assert_eq!(map.small.weight, reference.weight_of(&reference.small));
                assert_eq!(map.units(), reference.weight());
                assert!(map.units() <= budget, "가중치 합이 예산을 넘었습니다");
                assert_eq!(map.is_empty(), reference.entries.is_empty());
                for candidate in 0..64u16 {
                    assert_eq!(
                        map.peek(&candidate),
                        reference.entries.get(&candidate).map(|(value, _, _)| value)
                    );
                    assert_eq!(
                        map.contains_key(&candidate),
                        reference.entries.contains_key(&candidate)
                    );
                }
            }
        }
    }

    #[test]
    fn a_budget_smaller_than_one_unit_holds_nothing() {
        let mut map = BoundedMap::weighted(4, UNIT - 1, RandomState::new());
        map.put_weighted(1u32, 1u32, 1);
        assert!(map.is_empty(), "예산보다 무거운 값을 받았습니다");
    }

    #[test]
    /// Room for a value heavier than the small queue's share would come out of the main queue, so a
    /// flood of such values seen once would push out the values in use.
    fn a_value_heavier_than_the_small_share_is_refused_without_evicting() {
        let mut map = BoundedMap::weighted(100, 100 * UNIT, RandomState::new());
        for key in 0..95u32 {
            map.put(key, key);
        }

        map.put_weighted(1000, 0, 10 * UNIT + 1);
        assert!(!map.contains_key(&1000));
        assert_eq!(map.len(), 95, "거절한 값이 다른 항목을 밀어냈습니다");

        map.put_weighted(1001, 0, 10 * UNIT);
        assert!(
            map.contains_key(&1001),
            "작은 큐 몫만큼 무거운 값은 받아야 합니다"
        );
        assert!(map.units() <= 100);

        let mut gone = Vec::new();
        map.put_weighted_with(
            1001,
            1,
            10 * UNIT + 1,
            |_, _| false,
            |key, val| {
                gone.push((key, val));
            },
        );
        assert!(
            !map.contains_key(&1001),
            "너무 무거운 값으로 덮어쓴 키에 옛 값이 남았습니다"
        );
        assert_eq!(
            gone,
            [(1001, 0), (1001, 1)],
            "지운 옛 값과 거절한 새 값을 모두 알려야 합니다"
        );
    }

    #[test]
    /// Entries far lighter than the budget allows leave the count to bind. The small queue must
    /// still stop at a tenth of the count, or keys seen once would push out the keys in use.
    fn light_keys_seen_once_leave_the_used_ones_in_place() {
        let mut map = BoundedMap::weighted(100, 100 * 20 * UNIT, RandomState::new());
        for key in 0..10u32 {
            map.put_weighted(key, key, UNIT);
            map.get(&key);
        }
        for key in 1_000..11_000u32 {
            map.put_weighted(key, key, UNIT);
        }
        let kept = (0..10u32).filter(|key| map.contains_key(key)).count();
        assert_eq!(kept, 10, "한 번만 온 키들이 쓰이는 키를 밀어냈습니다");
    }

    #[test]
    /// A caller that also keeps the entries elsewhere must hear of each one that leaves, or its copy
    /// would outgrow the map.
    fn put_weighted_with_reports_every_entry_that_leaves() {
        let mut map = BoundedMap::weighted(16, 16 * 4 * UNIT, RandomState::new());
        let mut copy = HashSet::new();
        let mut state = 0x3c6e_f372_fe94_f82bu64;
        for step in 0..20_000u32 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let key = ((state >> 32) as u16) & 63;
            // Up to about three times the small queue's share, so some values are refused.
            let bytes = 1 + (state >> 48) as usize % (16 * UNIT);
            copy.insert((key, step));
            map.put_weighted_with(
                key,
                step,
                bytes,
                |_, _| false,
                |gone, val| {
                    copy.remove(&(gone, val));
                },
            );
            let held: HashSet<(u16, u32)> = map.iter().map(|(key, val)| (*key, *val)).collect();
            assert_eq!(copy, held, "맵을 떠난 항목을 알리지 않았습니다");
        }
    }

    #[test]
    /// A key may hold what readers of its entry need, so the replaced entry leaves with its own key.
    fn overwriting_stores_the_new_key_and_hands_back_the_old_pair() {
        #[derive(Debug)]
        struct Tagged(u32, &'static str);
        impl PartialEq for Tagged {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }
        impl Eq for Tagged {}
        impl Hash for Tagged {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.0.hash(state);
            }
        }

        let mut map = BoundedMap::new(4);
        map.put(Tagged(1, "old"), 10u32);
        let mut gone = Vec::new();
        map.put_weighted_with(
            Tagged(1, "new"),
            11,
            UNIT,
            |_, _| false,
            |key, val| gone.push((key.1, val)),
        );
        assert_eq!(
            gone,
            [("old", 10)],
            "덮어쓴 옛 키와 값을 함께 넘겨야 합니다"
        );
        let held: Vec<_> = map.iter().map(|(key, val)| (key.1, *val)).collect();
        assert_eq!(held, [("new", 11)], "새 키를 저장해야 합니다");
    }

    #[test]
    /// Uses only the caller sees keep an entry one more round, as in `evict_with`.
    fn put_weighted_with_counts_the_callers_uses() {
        let mut map = BoundedMap::new(2);
        map.put(1u32, 1u32);
        map.put(2, 2);
        let mut gone = Vec::new();
        map.put_weighted_with(3, 3, UNIT, |key, _| *key == 1, |key, _| gone.push(key));
        assert_eq!(
            gone,
            [2],
            "쓰인 항목 대신 쓰이지 않은 항목을 내보내야 합니다"
        );
    }
}
