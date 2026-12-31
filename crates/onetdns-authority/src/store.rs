use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use onetdns_core::memory::Share;
use onetdns_proto::name::parent_canonical_key;
use onetdns_proto::{Name, RecordType, Soa};

use super::layout::owner_hash;
use super::query::Response;
use super::Zone;

/// A change copies the shard list and the shards it lands in, about 2 sqrt(N) entries.
#[derive(Clone)]
pub struct ZoneStore {
    hasher: RandomState,
    shards: Box<[Arc<Shard>]>,
    len: usize,
    origin_set_id: u64,
    depths: u128,
}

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

/// A shard keeps at most four slots an entry; the zone, its share and five blocks are `Arc`s.
pub(super) fn entry_bytes(origin: &Name, soa: &Soa) -> usize {
    let names = [origin, &soa.mname, &soa.rname].map(Name::heap_bytes);
    size_of::<Entry>()
        + 4 * size_of::<Slot>()
        + 7 * 2 * size_of::<usize>()
        + names.iter().sum::<usize>()
        + size_of::<Zone>()
        + size_of::<Share>()
}

/// 8 bytes, so several fit in a cache line.
#[derive(Clone, Copy, Default)]
struct Slot {
    /// High hash bits with the low bit set, since 0 marks an empty slot.
    tag: u32,
    entry: u32,
}

#[derive(Default)]
struct Shard {
    /// Half full: a miss reads 2.5 slots, against 8.5 at three quarters.
    slots: Box<[Slot]>,
    entries: Box<[Entry]>,
    /// Bit n is set when an origin here has n labels.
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

/// The shard comes from the high half and the slot from the low, so they share no bits.
fn shard_index(hash: u64, count: usize) -> usize {
    (hash >> 32) as usize & (count - 1)
}

/// A change costs count + len / count entries, least at count = sqrt(len).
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
        }
    }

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

    pub fn origin_set_id(&self) -> u64 {
        self.origin_set_id
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.shards.iter().flat_map(|shard| shard.entries.iter())
    }

    pub fn zones(&self) -> impl Iterator<Item = &Zone> {
        self.entries().map(|entry| &*entry.zone)
    }

    pub fn zone_exact(&self, origin: &Name) -> Option<&Zone> {
        let mut storage = [0u8; 255];
        self.zone_exact_key(origin.canonical_key_into(&mut storage)?)
    }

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

    pub fn zone_for(&self, qname: &Name) -> Option<&Zone> {
        let mut storage = [0u8; 255];
        self.zone_for_key(qname.canonical_key_into(&mut storage)?)
    }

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

    /// RFC 4035: the DS at an apex belongs to the parent zone.
    pub(super) fn zone_answering_key(&self, key: &[u8], qtype: RecordType) -> Option<&Zone> {
        let zone = self.zone_for_key(key)?;
        if qtype != RecordType::DS || zone.names.apex() != key {
            return Some(zone);
        }
        parent_canonical_key(key)
            .and_then(|parent| self.zone_for_key(parent))
            .or(Some(zone))
    }

    pub fn zone_answering(&self, qname: &Name, qtype: RecordType) -> Option<&Zone> {
        let mut storage = [0u8; 255];
        self.zone_answering_key(qname.canonical_key_into(&mut storage)?, qtype)
    }

    pub fn query(&self, qname: &Name, qtype: RecordType) -> Option<Response> {
        self.zone_answering(qname, qtype)
            .map(|z| z.query(qname, qtype))
    }

    pub fn query_signed(&self, qname: &Name, qtype: RecordType) -> Option<Response> {
        self.zone_answering(qname, qtype)
            .map(|z| z.query_signed(qname, qtype))
    }

    pub fn query_minimal_any(&self, qname: &Name) -> Option<Response> {
        self.zone_for(qname).map(|z| z.query_minimal_any(qname))
    }
}

#[cfg(test)]
#[path = "../tests/unit/store.rs"]
mod tests;
