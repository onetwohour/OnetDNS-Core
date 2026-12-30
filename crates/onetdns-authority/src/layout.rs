//! How a zone stores its records and names.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use onetdns_proto::name::parent_canonical_key;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::Zone;

/// An ANY answer is built from every record of its owner, and no answer needs more records than a
/// response can carry.
pub(super) const MAX_OWNER_RECORDS: usize = onetdns_proto::message::MAX_RESPONSE_RECORDS;

pub(super) const WILDCARD_LABEL: [u8; 2] = [1, b'*'];

const WILDCARD_BELOW: u16 = 1 << 15;
const _: () = assert!(MAX_OWNER_RECORDS < WILDCARD_BELOW as usize);

const HEADER_LEN: usize = 3;

pub(super) fn shared<T: Copy>(empty: T, count: usize, items: impl Iterator<Item = T>) -> Arc<[T]> {
    let mut shared: Arc<[T]> = std::iter::repeat_n(empty, count).collect();
    for (slot, item) in Arc::make_mut(&mut shared).iter_mut().zip(items) {
        *slot = item;
    }
    shared
}

pub(super) fn same_owner(left: &Record, right: &Record) -> bool {
    left.name.eq_ignore_case(&right.name)
}

/// 12 bytes, so several fit in a cache line. The key is not stored here: the tag filters most
/// mismatches, and only survivors fetch the key from metadata for comparison.
#[derive(Clone, Copy)]
struct NameSlot {
    /// Upper hash bits with the low bit set, since 0 marks an empty slot.
    tag: u32,
    metadata_start: u32,
    record_start: u32,
}

#[derive(Clone, Copy)]
struct NameEntry {
    start: u32,
    count: u16,
}

impl NameEntry {
    fn len(self) -> usize {
        usize::from(self.count & !WILDCARD_BELOW)
    }

    fn of<T>(self, records: &[T]) -> Option<&[T]> {
        let start = self.start as usize;
        records.get(start..start.checked_add(self.len())?)
    }
}

#[derive(Clone)]
pub(super) struct NameIndex {
    /// Length is always a power of two, so the modulo is a mask.
    slots: Arc<[NameSlot]>,
    metadata: Arc<[u8]>,
    hash_builder: RandomState,
}

#[derive(Default)]
pub(super) struct IndexSize {
    names: usize,
    metadata: usize,
    pub(super) flat: bool,
}

impl IndexSize {
    pub(super) fn of(records: &[Record], apex: &[u8]) -> Result<Self, String> {
        let mut size = Self {
            flat: true,
            ..Self::default()
        };
        each_name(records, apex, |key, _| {
            size.names += 1;
            size.metadata += HEADER_LEN + key.len();
            size.flat &= !key.starts_with(&WILDCARD_LABEL);
        })?;
        if u32::try_from(size.metadata.max(records.len())).is_err() {
            return Err("The zone has more records than its index can address".into());
        }
        Ok(size)
    }

    /// A fuller table makes linear probes long.
    fn slots(&self) -> usize {
        (self.names + self.names / 4 + 1).next_power_of_two()
    }

    pub(super) fn bytes(&self) -> usize {
        self.slots() * size_of::<NameSlot>() + self.metadata
    }
}

fn each_name(
    records: &[Record],
    apex: &[u8],
    mut each: impl FnMut(&[u8], u16),
) -> Result<(), String> {
    let (mut previous, mut current) = (&mut [0u8; 255], &mut [0u8; 255]);
    previous[..apex.len()].copy_from_slice(apex);
    let mut previous_len = apex.len();
    for owned in records.chunk_by(same_owner) {
        let name = &owned[0].name;
        if owned.len() > MAX_OWNER_RECORDS {
            return Err(format!(
                "One name has more records than allowed ({MAX_OWNER_RECORDS}): {}",
                name.to_ascii_lower()
            ));
        }
        let key = name
            .canonical_key_into(current)
            .ok_or("DNS owner name exceeds the maximum wire length")?;
        let known = shared_suffix_len(&previous[..previous_len], key);
        let (mut above, mut count) = ([0u8; 128], 0);
        let mut at = usize::from(key[0]) + 1;
        while key.len() > known + at {
            above[count] = at as u8;
            count += 1;
            at += usize::from(key[at]) + 1;
        }
        for &at in above[..count].iter().rev() {
            each(&key[usize::from(at)..], 0);
        }
        each(key, owned.len() as u16);
        previous_len = key.len();
        std::mem::swap(&mut previous, &mut current);
    }
    Ok(())
}

fn shared_suffix_len<'k>(mut left: &'k [u8], mut right: &'k [u8]) -> usize {
    while left != right {
        let longer = if left.len() >= right.len() {
            &mut left
        } else {
            &mut right
        };
        *longer = parent_canonical_key(longer).unwrap_or_default();
    }
    left.len()
}

fn metadata_at(metadata: &[u8], at: usize) -> Option<(&[u8], u16)> {
    let (&[len, low, high], rest) = metadata.get(at..)?.split_first_chunk::<HEADER_LEN>()?;
    let key = rest.get(..usize::from(len))?;
    Some((key, u16::from_le_bytes([low, high])))
}

/// Never returns 0.
pub(super) fn owner_hash(hash_builder: &RandomState, key: &[u8]) -> u64 {
    let mut hasher = hash_builder.build_hasher();
    hasher.write(key);
    hasher.finish().max(1)
}

impl NameIndex {
    pub(super) fn build(records: &[Record], apex: &[u8], size: &IndexSize) -> Result<Self, String> {
        let empty = NameSlot {
            tag: 0,
            metadata_start: 0,
            record_start: 0,
        };
        let mut index = Self {
            slots: std::iter::repeat_n(empty, size.slots()).collect(),
            metadata: std::iter::repeat_n(0, size.metadata).collect(),
            hash_builder: RandomState::new(),
        };
        let slots = Arc::make_mut(&mut index.slots);
        let metadata = Arc::make_mut(&mut index.metadata);
        let hash_builder = &index.hash_builder;
        let mask = slots.len() - 1;
        let (mut written, mut record_start) = (0, 0);
        each_name(records, apex, |key, count| {
            if key.starts_with(&WILDCARD_LABEL) {
                let parent = &key[WILDCARD_LABEL.len()..];
                let hash = owner_hash(hash_builder, parent);
                if let Some((slot, _)) = find(slots, metadata, hash, parent) {
                    let high = slot.metadata_start as usize + HEADER_LEN - 1;
                    metadata[high] |= (WILDCARD_BELOW >> 8) as u8;
                }
            }
            let entry = &mut metadata[written..written + HEADER_LEN + key.len()];
            entry[0] = key.len() as u8;
            entry[1..HEADER_LEN].copy_from_slice(&count.to_le_bytes());
            entry[HEADER_LEN..].copy_from_slice(key);

            let hash = owner_hash(hash_builder, key);
            let mut at = hash as usize & mask;
            while slots[at].tag != 0 {
                at = (at + 1) & mask;
            }
            slots[at] = NameSlot {
                tag: tag_of(hash),
                metadata_start: written as u32,
                record_start,
            };
            written += HEADER_LEN + key.len();
            record_start += u32::from(count);
        })?;
        Ok(index)
    }

    fn get(&self, key: &[u8]) -> Option<NameEntry> {
        let hash = owner_hash(&self.hash_builder, key);
        let (slot, count) = find(&self.slots, &self.metadata, hash, key)?;
        Some(NameEntry {
            start: slot.record_start,
            count,
        })
    }

    pub(super) fn records_at<'a>(
        &self,
        records: &'a [Record],
        name: &Name,
    ) -> Option<(usize, &'a [Record])> {
        let mut key = [0u8; 255];
        let entry = self.get(name.canonical_key_into(&mut key)?)?;
        Some((entry.start as usize, entry.of(records)?))
    }

    fn names(&self) -> impl Iterator<Item = (&[u8], NameEntry)> {
        let (mut at, mut start) = (0, 0);
        std::iter::from_fn(move || {
            let (key, count) = metadata_at(&self.metadata, at)?;
            let entry = NameEntry { start, count };
            at += HEADER_LEN + key.len();
            start += entry.len() as u32;
            Some((key, entry))
        })
    }
}

fn tag_of(hash: u64) -> u32 {
    ((hash >> 32) as u32) | 1
}

fn find<'a>(
    slots: &'a [NameSlot],
    metadata: &[u8],
    hash: u64,
    key: &[u8],
) -> Option<(&'a NameSlot, u16)> {
    let tag = tag_of(hash);
    let mask = slots.len() - 1;
    let mut index = hash as usize & mask;
    loop {
        let slot = &slots[index];
        if slot.tag == 0 {
            return None;
        }
        if slot.tag == tag {
            let (held, count) = metadata_at(metadata, slot.metadata_start as usize)?;
            if held == key {
                return Some((slot, count));
            }
        }
        index = (index + 1) & mask;
    }
}

/// Arena form of a record. A and AAAA dominate most zones, so they hold only their value, and other
/// types point into an arena. The variant stays a few words instead of the largest RData, so the
/// arena fits in cache far better.
///
/// The owner name lives in the index and is attached again when building a response.
#[derive(Clone)]
pub(super) struct StoredRecord {
    /// Top 2 bits are the kind, the rest the TTL. For Other, the TTL field holds the record type
    /// instead, and the TTL lives in the full record in the arena.
    tagged: u32,
    /// The address for A, an AAAA arena index for AAAA, a record arena index otherwise.
    pub(super) payload: u32,
}

const STORED_TAG_SHIFT: u32 = 30;
pub(super) const STORED_TAG_A: u32 = 0;
pub(super) const STORED_TAG_AAAA: u32 = 1;
const STORED_TAG_OTHER: u32 = 2;
const STORED_VALUE_MASK: u32 = (1 << STORED_TAG_SHIFT) - 1;

/// About 34 years. RFC 2181 treats TTLs with the top bit set as 0, leaving 31 usable bits, and the
/// kind takes one more. Longer TTLs are clamped at load.
const STORED_TTL_MAX: u32 = STORED_VALUE_MASK;

pub(super) fn stored(records: &[Record]) -> Arc<[StoredRecord]> {
    let (mut addresses, mut others) = (0, 0);
    let next = |count: &mut u32| {
        *count += 1;
        *count - 1
    };
    records
        .iter()
        .map(|record| {
            let ttl = record.ttl.min(STORED_TTL_MAX);
            let (tag, value, payload) = match &record.rdata {
                RData::A(address) => (STORED_TAG_A, ttl, u32::from(*address)),
                RData::Aaaa(_) => (STORED_TAG_AAAA, ttl, next(&mut addresses)),
                _ => (
                    STORED_TAG_OTHER,
                    u32::from(record.rtype.0),
                    next(&mut others),
                ),
            };
            StoredRecord {
                tagged: (tag << STORED_TAG_SHIFT) | value,
                payload,
            }
        })
        .collect()
}

impl StoredRecord {
    pub(super) fn tag(&self) -> u32 {
        self.tagged >> STORED_TAG_SHIFT
    }

    /// Meaningful only for A and AAAA.
    pub(super) fn ttl(&self) -> u32 {
        self.tagged & STORED_VALUE_MASK
    }

    /// Other keeps its type in the TTL field, so this never reads the arena.
    pub(super) fn rtype(&self) -> RecordType {
        match self.tag() {
            STORED_TAG_A => RecordType::A,
            STORED_TAG_AAAA => RecordType::AAAA,
            _ => RecordType((self.tagged & STORED_VALUE_MASK) as u16),
        }
    }

    /// None for compact variants.
    pub(super) fn full<'a>(&self, others: &'a [Record]) -> Option<&'a Record> {
        (self.tag() == STORED_TAG_OTHER).then(|| others.get(self.payload as usize))?
    }

    fn materialize(
        &self,
        owner: &Name,
        addresses: &[Ipv6Addr],
        others: &[Record],
    ) -> Option<Record> {
        let (ttl, rdata) = match self.tag() {
            STORED_TAG_A => (self.ttl(), RData::A(Ipv4Addr::from(self.payload))),
            STORED_TAG_AAAA => (
                self.ttl(),
                RData::Aaaa(*addresses.get(self.payload as usize)?),
            ),
            _ => {
                let record = others.get(self.payload as usize)?;
                (record.ttl, record.rdata.clone())
            }
        };
        Some(Record::new(owner.clone(), ttl, rdata))
    }
}

/// Borrows one RRset from an owner's records, which are sorted by type. A single-type owner, the
/// common case, is returned whole after checking the first and last; only mixed owners binary
/// search, so large A/AAAA RRsets are not walked twice.
pub(super) fn stored_rrset(records: &[StoredRecord], rtype: RecordType) -> &[StoredRecord] {
    rrset_by(records, rtype, StoredRecord::rtype)
}

pub(super) fn full_rrset(records: &[Record], rtype: RecordType) -> &[Record] {
    rrset_by(records, rtype, |record| record.rtype)
}

fn rrset_by<T>(records: &[T], rtype: RecordType, type_of: impl Fn(&T) -> RecordType) -> &[T] {
    let (Some(first), Some(last)) = (records.first(), records.last()) else {
        return records;
    };
    if type_of(first) == rtype && type_of(last) == rtype {
        return records;
    }
    let tail = &records[records.partition_point(|record| type_of(record).0 < rtype.0)..];
    &tail[..tail.partition_point(|record| type_of(record) == rtype)]
}

#[derive(Clone, Copy)]
pub(super) struct Node<'a> {
    pub(super) records: &'a [StoredRecord],
    pub(super) wildcard_below: bool,
}

impl Zone {
    pub(super) fn node(&self, key: &[u8]) -> Option<Node<'_>> {
        let entry = self.names.get(key)?;
        Some(Node {
            records: entry.of(&self.records)?,
            wildcard_below: entry.count & WILDCARD_BELOW != 0,
        })
    }

    pub(super) fn owner(&self, name: &Name) -> Option<&[StoredRecord]> {
        let mut key = [0u8; 255];
        Some(self.node(name.canonical_key_into(&mut key)?)?.records)
    }

    pub(super) fn owners(&self) -> impl Iterator<Item = (&[u8], &[StoredRecord])> {
        self.names
            .names()
            .filter_map(|(key, entry)| Some((key, entry.of(&self.records)?)))
            .filter(|(_, records)| !records.is_empty())
    }

    pub(super) fn at_name(&self, record: &StoredRecord, owner: &Name) -> Option<Record> {
        record.materialize(owner, &self.addresses, &self.others)
    }

    pub(super) fn of_type(
        &self,
        records: &[StoredRecord],
        rtype: RecordType,
        owner: &Name,
    ) -> Vec<Record> {
        stored_rrset(records, rtype)
            .iter()
            .filter_map(|record| self.at_name(record, owner))
            .collect()
    }
}

#[cfg(test)]
#[path = "../tests/unit/layout.rs"]
mod tests;
