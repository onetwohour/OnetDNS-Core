//! The set of zones, and which one answers a name.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_proto::name::parent_canonical_key;
use onetdns_proto::{Name, RecordType};

use super::layout::owner_hash;
use super::query::Response;
use super::Zone;

/// Finds the zone with the longest matching suffix.
///
/// Zones sit in shards picked by a keyed hash of their name. A change copies the shard list and
/// rebuilds only the shards it lands in, so replacing one of N zones copies about 2√N entries rather
/// than N, and a changed store shares every other shard with the one it came from.
#[derive(Clone)]
pub struct ZoneStore {
    /// Kept by every store `with_changes` derives, so the shards it leaves alone stay placed.
    hasher: RandomState,
    shards: Box<[Arc<Shard>]>,
    len: usize,
    origin_set_id: u64,
    /// The shards' `depths` together.
    depths: u128,
    source_bytes: SourceBytes,
}

/// The `Zone::footprint` of each named source's zones together. A source with no zone left has no
/// key.
#[derive(Clone, Default)]
struct SourceBytes(HashMap<Arc<str>, usize>);

impl SourceBytes {
    fn add(&mut self, zone: &Zone) {
        if let Some(source) = &zone.home.source {
            *self.0.entry(source.clone()).or_default() += zone.footprint;
        }
    }

    fn remove(&mut self, zone: &Zone) {
        let Some(source) = zone.source_name() else {
            return;
        };
        if let Some(bytes) = self.0.get_mut(source) {
            *bytes -= zone.footprint;
            if *bytes == 0 {
                self.0.remove(source);
            }
        }
    }
}

/// Process-wide, so stores built apart never share an ID by chance: a store rebuilt from the config
/// replaces one it did not derive from.
static LAST_ORIGIN_SET_ID: AtomicU64 = AtomicU64::new(0);

fn new_origin_set_id() -> u64 {
    LAST_ORIGIN_SET_ID.fetch_add(1, Ordering::Relaxed) + 1
}

#[derive(Clone)]
struct Entry {
    hash: u64,
    key: Arc<[u8]>,
    zone: Arc<Zone>,
}

/// 8 bytes, so several fit in a cache line, and the tag turns most mismatches away before an entry
/// is read.
#[derive(Clone, Copy, Default)]
struct Slot {
    /// High hash bits with the low bit set, since 0 marks an empty slot.
    tag: u32,
    /// A shard holds about √N entries, so a position fits in 32 bits for any N that fits in memory.
    entry: u32,
}

/// An open-addressing table over a dense array of entries. Built whole and never changed, so probes
/// need no tombstones.
#[derive(Default)]
struct Shard {
    /// A power of two at most half full: zone selection mostly misses, and with linear probing a
    /// miss reads 2.5 slots on average at half load but 8.5 at three quarters.
    slots: Box<[Slot]>,
    entries: Box<[Entry]>,
    /// Bit n is set when an origin here has n labels. A name has at most 127.
    depths: u128,
}

impl Shard {
    fn new(entries: Vec<Entry>) -> Self {
        if entries.is_empty() {
            return Self::default();
        }
        let mask = (entries.len() * 2).next_power_of_two() - 1;
        let mut slots = vec![Slot::default(); mask + 1].into_boxed_slice();
        let mut depths: u128 = 0;
        for (position, entry) in entries.iter().enumerate() {
            let mut index = entry.hash as usize & mask;
            while slots[index].tag != 0 {
                index = (index + 1) & mask;
            }
            slots[index] = Slot {
                tag: tag_of(entry.hash),
                entry: position as u32,
            };
            depths |= 1 << depth(&entry.key);
        }
        Self {
            slots,
            entries: entries.into_boxed_slice(),
            depths,
        }
    }

    fn get(&self, hash: u64, key: &[u8]) -> Option<&Entry> {
        let mask = self.slots.len().checked_sub(1)?;
        let tag = tag_of(hash);
        let mut index = hash as usize & mask;
        loop {
            let slot = self.slots[index];
            if slot.tag == 0 {
                return None;
            }
            if slot.tag == tag {
                let entry = &self.entries[slot.entry as usize];
                if *entry.key == *key {
                    return Some(entry);
                }
            }
            index = (index + 1) & mask;
        }
    }
}

/// A change to one name: `zone` replaces it, or removes it when None.
struct Change {
    hash: u64,
    key: Arc<[u8]>,
    zone: Option<Arc<Zone>>,
}

impl Change {
    fn entry(&self) -> Option<Entry> {
        Some(Entry {
            hash: self.hash,
            key: self.key.clone(),
            zone: self.zone.clone()?,
        })
    }
}

/// `changes` sorted by hash.
fn names_entry(changes: &[Change], entry: &Entry) -> bool {
    let first = changes.partition_point(|change| change.hash < entry.hash);
    changes[first..]
        .iter()
        .take_while(|change| change.hash == entry.hash)
        .any(|change| change.key == entry.key)
}

fn tag_of(hash: u64) -> u32 {
    ((hash >> 32) as u32) | 1
}

/// Labels in a canonical key; the root has none.
fn depth(mut key: &[u8]) -> u32 {
    let mut labels = 0;
    while let Some(parent) = parent_canonical_key(key) {
        labels += 1;
        key = parent;
    }
    labels
}

fn depths_of(shards: &[Arc<Shard>]) -> u128 {
    shards.iter().fold(0, |depths, shard| depths | shard.depths)
}

/// The high half picks the shard and the low half the slot, so the two never share bits.
fn shard_index(hash: u64, count: usize) -> usize {
    (hash >> 32) as usize & (count - 1)
}

/// A change copies the shard list and one shard, about count + len / count entries, which is least
/// at count = √len. A power of two, so a mask picks the shard.
fn shard_count(len: usize) -> usize {
    let mut count = 1usize;
    while count.saturating_mul(count) < len {
        count *= 2;
    }
    count
}

impl Default for ZoneStore {
    fn default() -> Self {
        Self::placed(RandomState::new(), Vec::new(), 0)
    }
}

/// A later zone replaces an earlier one with the same origin.
impl FromIterator<Zone> for ZoneStore {
    fn from_iter<I: IntoIterator<Item = Zone>>(zones: I) -> Self {
        Self::new().with_changes(&[], zones.into_iter().collect())
    }
}

impl ZoneStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn placed(hasher: RandomState, entries: Vec<Entry>, origin_set_id: u64) -> Self {
        let len = entries.len();
        let mut source_bytes = SourceBytes::default();
        for entry in &entries {
            source_bytes.add(&entry.zone);
        }
        let count = shard_count(len);
        let mut parts: Vec<Vec<Entry>> = std::iter::repeat_with(Vec::new).take(count).collect();
        for entry in entries {
            parts[shard_index(entry.hash, count)].push(entry);
        }
        let shards: Box<[Arc<Shard>]> = parts
            .into_iter()
            .map(|part| Arc::new(Shard::new(part)))
            .collect();
        Self {
            hasher,
            depths: depths_of(&shards),
            shards,
            len,
            origin_set_id,
            source_bytes,
        }
    }

    /// A copy without the zones at `remove`, with `add` in place of any zone of the same origin.
    /// The last change to a name wins.
    ///
    /// The shard count grows with the store but never shrinks: shrinking at a size boundary would
    /// place every zone again on each change there, while a store that shrank pays only √ of its
    /// largest size per change.
    pub fn with_changes(&self, remove: &[Name], add: Vec<Zone>) -> ZoneStore {
        let mut latest = HashMap::new();
        for name in remove {
            latest.insert(name.canonical_key(), None);
        }
        for zone in add {
            latest.insert(zone.origin.canonical_key(), Some(zone));
        }
        let mut changes: Vec<Change> = latest
            .into_iter()
            .map(|(key, zone)| Change {
                hash: owner_hash(&self.hasher, &key),
                key: key.into(),
                zone: zone.map(Arc::new),
            })
            .collect();
        if self.is_empty() {
            let entries: Vec<Entry> = changes.iter().filter_map(Change::entry).collect();
            let id = if entries.is_empty() {
                self.origin_set_id
            } else {
                new_origin_set_id()
            };
            return Self::placed(self.hasher.clone(), entries, id);
        }
        let count = self.shards.len();
        changes.sort_unstable_by_key(|change| (shard_index(change.hash, count), change.hash));

        let mut next = self.clone();
        let mut origins_changed = false;
        for group in
            changes.chunk_by(|a, b| shard_index(a.hash, count) == shard_index(b.hash, count))
        {
            let index = shard_index(group[0].hash, count);
            let shard = &self.shards[index];
            for change in group {
                let held = shard.get(change.hash, &change.key);
                origins_changed |= held.is_some() != change.zone.is_some();
                if let Some(held) = held {
                    next.source_bytes.remove(&held.zone);
                }
                if let Some(zone) = &change.zone {
                    next.source_bytes.add(zone);
                }
            }
            let entries: Vec<Entry> = shard
                .entries
                .iter()
                .filter(|entry| !names_entry(group, entry))
                .cloned()
                .chain(group.iter().filter_map(Change::entry))
                .collect();
            next.len = next.len - shard.entries.len() + entries.len();
            next.shards[index] = Arc::new(Shard::new(entries));
        }
        if origins_changed {
            next.origin_set_id = new_origin_set_id();
            next.depths = depths_of(&next.shards);
        }
        if shard_count(next.len) > count {
            let entries = next.entries().cloned().collect();
            next = Self::placed(next.hasher, entries, next.origin_set_id);
        }
        next
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// The `Zone::footprint` of the zones named with `source` together. A source that gives its
    /// zones one at a time, as a catalog does its members, holds its budget against this.
    pub fn source_bytes(&self, source: &str) -> usize {
        self.source_bytes.0.get(source).copied().unwrap_or(0)
    }

    /// Stores with the same ID hold zones at the same origins. A change that only replaces zones
    /// keeps the ID; one that adds or removes an origin takes an ID never used before.
    pub fn origin_set_id(&self) -> u64 {
        self.origin_set_id
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.shards.iter().flat_map(|shard| shard.entries.iter())
    }

    /// In no particular order.
    pub fn zones(&self) -> impl Iterator<Item = &Zone> {
        self.entries().map(|entry| &*entry.zone)
    }

    /// For paths that name the apex, such as transfer requests.
    pub fn zone_exact(&self, origin: &Name) -> Option<&Zone> {
        let mut storage = [0u8; 255];
        self.zone_exact_key(origin.canonical_key_into(&mut storage)?)
    }

    /// `zone_exact` by `Name::canonical_key`.
    pub fn zone_exact_key(&self, key: &[u8]) -> Option<&Zone> {
        if self.is_empty() {
            return None;
        }
        self.find(key)
    }

    fn find(&self, key: &[u8]) -> Option<&Zone> {
        let hash = owner_hash(&self.hasher, key);
        self.shards[shard_index(hash, self.shards.len())]
            .get(hash, key)
            .map(|entry| &*entry.zone)
    }

    /// Deepest zone containing the name.
    pub fn zone_for(&self, qname: &Name) -> Option<&Zone> {
        let mut storage = [0u8; 255];
        self.zone_for_key(qname.canonical_key_into(&mut storage)?)
    }

    /// Longest suffix wins; picking a shorter one would let the parent answer names of a child
    /// zone. Only suffixes as deep as some origin are looked up, so a name outside every zone costs
    /// a hash per origin depth rather than one per label.
    pub(super) fn zone_for_key(&self, mut key: &[u8]) -> Option<&Zone> {
        if self.is_empty() {
            return None;
        }
        let mut labels = depth(key);
        let mut depths = self.depths & (u128::MAX >> (127 - labels.min(127)));
        while depths != 0 {
            let deepest = 127 - depths.leading_zeros();
            for _ in deepest..labels {
                key = parent_canonical_key(key)?;
            }
            labels = deepest;
            if let Some(zone) = self.find(key) {
                return Some(zone);
            }
            depths &= !(1 << deepest);
        }
        None
    }

    /// The zone that answers `qtype` at `qname`: the deepest one holding the name, except that DS
    /// at a zone apex is data of the parent (RFC 4035), so a parent zone served here answers it.
    pub fn zone_answering(&self, qname: &Name, qtype: RecordType) -> Option<&Zone> {
        let mut storage = [0u8; 255];
        let key = qname.canonical_key_into(&mut storage)?;
        let zone = self.zone_for_key(key)?;
        if qtype != RecordType::DS || !zone.origin().eq_ignore_case(qname) {
            return Some(zone);
        }
        parent_canonical_key(key)
            .and_then(|parent| self.zone_for_key(parent))
            .or(Some(zone))
    }

    pub fn query(&self, qname: &Name, qtype: RecordType) -> Option<Response> {
        self.zone_answering(qname, qtype)
            .map(|z| z.query(qname, qtype))
    }

    pub fn query_minimal_any(&self, qname: &Name) -> Option<Response> {
        self.zone_for(qname).map(|z| z.query_minimal_any(qname))
    }
}

#[cfg(test)]
#[path = "../tests/unit/store.rs"]
mod tests;
