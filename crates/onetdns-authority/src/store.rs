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
        if let Some(source) = &zone.source_name {
            *self.0.entry(source.clone()).or_default() += zone.footprint;
        }
    }

    fn remove(&mut self, zone: &Zone) {
        let Some(source) = zone.source_name.as_deref() else {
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
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use onetdns_proto::RData;

    use crate::parse::parse_zone;
    use crate::testing::{n, zone};

    fn tiny(origin: &str, serial: u32) -> Zone {
        parse_zone(
            &format!(
                "$ORIGIN {origin}.\n@ 60 IN SOA ns hostmaster {serial} 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n"
            ),
            origin,
        )
        .unwrap()
    }

    #[test]
    /// A DS RRset sits on the parent side of the cut, so the parent answers it although the child
    /// zone holds the name.
    fn ds_at_a_child_apex_is_answered_by_the_parent() {
        let parent = parse_zone(
            "$ORIGIN example.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\nchild 60 IN NS ns.child\nns.child 60 IN A 192.0.2.2\nchild 60 IN TYPE43 \\# 4 000d0200\n",
            "example",
        )
        .unwrap();
        let child = tiny("child.example", 1);
        let apex = n("child.example");
        let answered = |store: &ZoneStore, qtype| {
            let response = store.query(&apex, qtype).unwrap();
            response
                .answers
                .iter()
                .map(|record| record.rtype)
                .collect::<Vec<_>>()
        };
        let both = ZoneStore::from_iter([parent, child.clone()]);
        assert_eq!(
            answered(&both, RecordType::DS),
            [RecordType::DS],
            "부모가 가진 DS 대신 자식 존이 답했습니다"
        );
        assert_eq!(answered(&both, RecordType::SOA), [RecordType::SOA]);
        let alone = ZoneStore::from_iter([child]);
        assert!(
            answered(&alone, RecordType::DS).is_empty(),
            "부모 존이 없으면 자식 존이 DS 가 없다고 답해야 합니다"
        );
    }

    fn listed(store: &ZoneStore) -> Vec<(String, u32)> {
        let mut listed: Vec<(String, u32)> = store
            .zones()
            .map(|zone| (zone.origin().to_ascii_lower(), zone.soa().serial))
            .collect();
        listed.sort();
        listed
    }

    fn assert_source_bytes_match(store: &ZoneStore, round: u32) {
        let mut tallied: HashMap<&str, usize> = HashMap::new();
        for zone in store.zones() {
            *tallied.entry(zone.source_name().unwrap()).or_default() += zone.footprint();
        }
        assert_eq!(
            store.source_bytes.0.len(),
            tallied.len(),
            "{round}회차: 영역이 남지 않은 원본이 합계에 남았습니다"
        );
        for (source, bytes) in tallied {
            assert_eq!(
                store.source_bytes(source),
                bytes,
                "{round}회차: {source} 원본의 영역 크기"
            );
        }
    }

    #[test]
    fn store_matches_most_specific_zone() {
        let store = ZoneStore::from_iter([
            zone(),
            parse_zone(
                "$ORIGIN sub.example.com.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n",
                "sub.example.com",
            )
            .unwrap(),
        ]);
        assert!(store.zone_for(&n("www.example.com")).is_some());
        assert!(store
            .zone_for(&n("host.deep.sub.example.com"))
            .unwrap()
            .origin()
            .eq_ignore_case(&n("sub.example.com")));
        assert!(store.zone_for(&n("other.test")).is_none());
        assert!(store.query(&n("www.example.com"), RecordType::A).is_some());
        assert!(store
            .zone_exact(&n("SUB.Example.COM"))
            .unwrap()
            .origin()
            .eq_ignore_case(&n("sub.example.com")));
        assert!(store.zone_exact(&n("host.sub.example.com")).is_none());
        assert_eq!(store.len(), 2);
    }

    #[test]
    /// Lookups try only the depths some origin has. A depth that gains a zone must be tried again,
    /// one that loses its last zone must stop answering, and the deepest zone must still win.
    fn lookups_follow_origin_depths_as_zones_come_and_go() {
        let root = parse_zone(
            "$TTL 60\n. IN SOA ns.root. host.root. 1 60 60 3600 60\n. IN NS ns.root.\nns.root. IN A 192.0.2.1\n",
            ".",
        )
        .unwrap();
        let owner = |store: &ZoneStore, name: &str| {
            store
                .zone_for(&n(name))
                .map(|zone| zone.origin().to_string())
        };
        let store = ZoneStore::from_iter([tiny("test", 1)]);
        assert_eq!(owner(&store, "www.a.b.TEST").as_deref(), Some("test."));
        assert_eq!(owner(&store, "example"), None);

        let deeper = store.with_changes(&[], vec![tiny("a.b.test", 1)]);
        assert_eq!(owner(&deeper, "www.A.b.test").as_deref(), Some("a.b.test."));
        assert_eq!(owner(&deeper, "a.b.test").as_deref(), Some("a.b.test."));
        assert_eq!(owner(&deeper, "b.test").as_deref(), Some("test."));

        let without_parent = deeper.with_changes(&[n("test")], Vec::new());
        assert_eq!(
            owner(&without_parent, "www.a.b.test").as_deref(),
            Some("a.b.test.")
        );
        assert_eq!(owner(&without_parent, "www.b.test"), None);

        let with_root = without_parent.with_changes(&[], vec![root]);
        assert_eq!(owner(&with_root, "www.b.test").as_deref(), Some("."));
        assert_eq!(
            owner(&with_root, "www.a.b.test").as_deref(),
            Some("a.b.test.")
        );

        let emptied = with_root.with_changes(&[n("a.b.test"), n(".")], Vec::new());
        assert_eq!(owner(&emptied, "www.a.b.test"), None);
    }

    #[test]
    fn store_replaces_duplicate_zone_origin() {
        let make = |address: &str| {
            parse_zone(
                &format!(
                    "$ORIGIN duplicate.test.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\nwww 60 IN A {address}\n"
                ),
                "duplicate.test",
            )
            .unwrap()
        };
        let store = ZoneStore::from_iter([make("192.0.2.2"), make("192.0.2.3")]);
        assert_eq!(store.len(), 1);
        let response = store
            .query(&n("www.duplicate.test"), RecordType::A)
            .unwrap();
        assert!(matches!(
            response.answers[0].rdata,
            RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 3)
        ));
    }

    #[test]
    fn changes_remove_replace_and_add_by_origin() {
        let store = ZoneStore::from_iter(
            ["a.test", "b.test", "c.test", "d.test"].map(|origin| tiny(origin, 1)),
        );
        let next = store.with_changes(
            &[n("B.test"), n("absent.test")],
            vec![tiny("C.TEST", 2), tiny("e.test", 1)],
        );
        assert_eq!(
            listed(&next),
            [("a.test", 1), ("c.test", 2), ("d.test", 1), ("e.test", 1)]
                .map(|(origin, serial)| (origin.to_string(), serial))
        );
        assert_eq!(next.len(), 4);
        assert!(next.zone_exact(&n("b.test")).is_none());
        assert!(
            next.zone_exact(&n("a.test"))
                .unwrap()
                .same_build(store.zone_exact(&n("a.test")).unwrap()),
            "바뀌지 않은 영역이 다시 만들어졌다"
        );
        assert_eq!(listed(&store).len(), 4, "원래 저장소가 바뀌었다");
        assert!(
            store.zone_exact(&n("b.test")).is_some(),
            "원래 저장소가 바뀌었다"
        );
    }

    #[test]
    fn a_change_rebuilds_only_the_shard_it_lands_in() {
        let store = ZoneStore::from_iter((0..1000).map(|index| tiny(&format!("z{index}.test"), 1)));
        assert_eq!(
            store.shards.len(),
            32,
            "1000개를 덮는 제곱 중 가장 작은 2의 거듭제곱이어야 합니다"
        );
        let replaced = store.with_changes(&[], vec![tiny("z7.test", 2)]);
        let removed = store.with_changes(&[n("z8.test")], Vec::new());
        for next in [&replaced, &removed] {
            let rebuilt = store
                .shards
                .iter()
                .zip(next.shards.iter())
                .filter(|(before, after)| !Arc::ptr_eq(before, after))
                .count();
            assert_eq!(rebuilt, 1, "바꾼 영역이 든 샤드만 새로 지어야 합니다");
        }
        assert_eq!(replaced.zone_exact(&n("z7.test")).unwrap().soa().serial, 2);
        assert_eq!(replaced.len(), 1000);
        assert!(removed.zone_exact(&n("z8.test")).is_none());
        assert_eq!(removed.len(), 999);
    }

    #[test]
    fn changes_agree_with_a_plain_map_as_the_store_grows_and_shrinks() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        const NAMES: u64 = 500;
        let mut store = ZoneStore::new();
        let mut expected = BTreeMap::new();
        let mut largest = 0;
        let mut origins_by_id = HashMap::from([(store.origin_set_id(), Vec::new())]);
        let mut kept_rounds = 0;
        for round in 0..300u32 {
            let mut remove = Vec::new();
            let mut add = Vec::new();
            for _ in 0..random(8) + 1 {
                let origin = format!("z{}.test", random(NAMES));
                // Removals are rare in the first half and common in the second, so the store grows
                // past a shard boundary and then shrinks back below it.
                if random(if round < 150 { 8 } else { 4 }) < if round < 150 { 1 } else { 3 } {
                    remove.push(origin);
                } else {
                    add.push((origin, round));
                }
            }
            let id_before = store.origin_set_id();
            let origins_before: Vec<String> = expected.keys().cloned().collect();
            for origin in &remove {
                expected.remove(origin);
            }
            for (origin, serial) in &add {
                expected.insert(origin.clone(), *serial);
            }
            store = store.with_changes(
                &remove
                    .iter()
                    .map(|origin| n(&origin.to_ascii_uppercase()))
                    .collect::<Vec<_>>(),
                add.iter()
                    .map(|(origin, serial)| {
                        tiny(origin, *serial).with_source_name(format!("s{}", serial % 3).into())
                    })
                    .collect(),
            );
            largest = largest.max(store.len());
            assert_source_bytes_match(&store, round);

            let listed_expected: Vec<(String, u32)> = expected
                .iter()
                .map(|(origin, serial)| (origin.clone(), *serial))
                .collect();
            assert_eq!(listed(&store), listed_expected, "{round}회차의 영역 목록");
            assert_eq!(store.len(), expected.len());
            let origins: Vec<String> = expected.keys().cloned().collect();
            let moved = store.origin_set_id() != id_before;
            assert_eq!(
                moved,
                origins != origins_before,
                "{round}회차: 식별자는 영역 이름이 들고 날 때만 바뀌어야 합니다"
            );
            kept_rounds += usize::from(!moved);
            let named = origins_by_id
                .entry(store.origin_set_id())
                .or_insert_with(|| origins.clone());
            assert_eq!(
                *named, origins,
                "{round}회차: 같은 식별자가 다른 영역 이름 집합을 가리킵니다"
            );
            for index in 0..NAMES {
                let origin = format!("z{index}.test");
                let found = store
                    .zone_for(&n(&format!("www.Z{index}.TEST")))
                    .map(|zone| zone.soa().serial);
                assert_eq!(
                    found,
                    expected.get(&origin).copied(),
                    "{round}회차의 {origin}"
                );
            }
        }
        assert!(
            largest > 256 && store.len() < 256,
            "저장소가 샤드 수가 바뀌는 크기를 넘나들어야 합니다: {largest}, {}",
            store.len()
        );
        assert_eq!(
            store.shards.len(),
            shard_count(largest),
            "샤드 수는 가장 컸던 크기를 따라 늘고 줄지 않아야 합니다"
        );
        assert!(
            kept_rounds > 0,
            "영역을 바꾸기만 한 회차가 없어 식별자를 지키는 경우를 시험하지 못했습니다"
        );
    }

    #[test]
    /// The published catalog is rebuilt when this ID moves, so an ID that stays while origins come
    /// or go leaves it stale, and so does one a store built apart happens to share.
    fn the_origin_set_id_moves_only_when_origins_come_or_go() {
        let store = ZoneStore::from_iter([tiny("a.test", 1), tiny("b.test", 1)]);
        let id = store.origin_set_id();
        assert_eq!(
            store
                .with_changes(&[n("absent.test")], vec![tiny("A.TEST", 2)])
                .origin_set_id(),
            id,
            "영역을 바꾸기만 했는데 식별자가 바뀌었습니다"
        );
        assert_ne!(
            store
                .with_changes(&[n("a.test")], vec![tiny("c.test", 1)])
                .origin_set_id(),
            id,
            "영역 하나를 빼고 하나를 더했는데 식별자가 그대로입니다"
        );
        let emptied = store.with_changes(&[n("a.test"), n("b.test")], Vec::new());
        assert_ne!(emptied.origin_set_id(), id);
        assert_eq!(
            emptied
                .with_changes(&[n("a.test")], Vec::new())
                .origin_set_id(),
            emptied.origin_set_id(),
            "빈 저장소에서 아무것도 빼지 않았는데 식별자가 바뀌었습니다"
        );
        assert_ne!(
            ZoneStore::from_iter([tiny("c.test", 1)]).origin_set_id(),
            id,
            "따로 만든 저장소가 다른 영역으로 같은 식별자를 가졌습니다"
        );
    }

    #[test]
    fn placement_differs_per_store() {
        let zones: Vec<Zone> = (0..256)
            .map(|index| tiny(&format!("z{index}.test"), 1))
            .collect();
        let first = ZoneStore::from_iter(zones.clone());
        let second = ZoneStore::from_iter(zones);
        let moved = (0..256)
            .filter(|index| {
                let key = n(&format!("z{index}.test")).canonical_key();
                let shard = |store: &ZoneStore| {
                    shard_index(owner_hash(&store.hasher, &key), store.shards.len())
                };
                shard(&first) != shard(&second)
            })
            .count();
        assert!(
            moved > 128,
            "샤드 배치가 저장소마다 달라야 이름을 골라 한 샤드에 몰 수 없습니다: {moved}"
        );
    }
}
