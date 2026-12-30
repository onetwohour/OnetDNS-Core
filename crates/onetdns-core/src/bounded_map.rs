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
#[path = "../tests/unit/bounded_map.rs"]
mod tests;
