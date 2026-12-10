//! How a zone stores its records: one arena, packed A and AAAA values, an owner index of
//! 8-byte ranges, and flags per name.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::Ipv4Addr;
use std::sync::Arc;

use onetdns_proto::{Name, RData, Record, RecordType};

use super::Zone;

pub(super) const MAX_OWNER_RECORDS: usize = 4_096;

pub(super) const NAME_EXISTS: u8 = 1;
pub(super) const NAME_HAS_WILDCARD: u8 = 2;
pub(super) const NAME_HAS_DNAME: u8 = 4;

/// Drops the first label; None at the root.
pub(super) fn parent_canonical_key(key: &[u8]) -> Option<&[u8]> {
    let label_len = usize::from(*key.first()?);
    if label_len == 0 {
        return None;
    }
    key.get(label_len.checked_add(1)?..)
}

#[derive(Clone)]
pub(super) struct RecordLocation {
    pub(super) owner: Vec<u8>,
    /// Index among that owner's records.
    pub(super) offset: usize,
}

/// One owner's records, contiguous in the arena.
#[derive(Clone, Copy)]
struct RecordRange {
    start: u32,
    len: u16,
}

/// 8 bytes, so several fit in a cache line. The key is not stored here: the tag filters most
/// mismatches, and only survivors fetch the key from metadata for comparison.
#[derive(Clone, Copy)]
struct OwnerSlot {
    /// Upper hash bits with the low bit set, since 0 marks an empty slot.
    tag: u32,
    metadata_start: u32,
    record_start: u32,
}

/// Open-addressing table from owner name to record range, chosen over std's map for layout: small
/// slots share cache lines, and keys are packed into one arena, so owners need no allocation each.
#[derive(Clone)]
pub(super) struct OwnerIndex {
    /// Length is always a power of two, so the modulo is a mask.
    slots: Arc<[OwnerSlot]>,

    /// Key length, record count, and key bytes, back to back.
    metadata: Arc<[u8]>,
    hash_builder: RandomState,
}

/// An `OwnerIndex` being filled at load time. Both arrays are allocated at their final size in the
/// shared form, so finishing copies nothing.
struct OwnerIndexBuilder {
    index: OwnerIndex,
    /// Metadata bytes written so far.
    written: usize,
}

impl OwnerIndexBuilder {
    /// At least 1.25 slots per owner: the table never grows after load, and a high load factor
    /// makes linear probes long.
    fn new(owner_count: usize, metadata_len: usize) -> Result<Self, String> {
        let minimum_slots = owner_count
            .checked_mul(5)
            .and_then(|value| value.checked_add(3))
            .map(|value| value / 4)
            .ok_or_else(|| "Zone owner index size overflowed".to_string())?;
        let slot_count = minimum_slots
            .max(2)
            .checked_next_power_of_two()
            .ok_or_else(|| "Zone owner index size overflowed".to_string())?;
        let empty = OwnerSlot {
            tag: 0,
            metadata_start: 0,
            record_start: 0,
        };
        Ok(Self {
            index: OwnerIndex {
                slots: std::iter::repeat_n(empty, slot_count).collect(),
                metadata: std::iter::repeat_n(0, metadata_len).collect(),
                hash_builder: RandomState::new(),
            },
            written: 0,
        })
    }

    /// Called once per owner. Writes key length, record count, and key bytes to metadata and
    /// stores the start in the slot, probing to the next slot on collision.
    fn insert(&mut self, key: &[u8], range: RecordRange) -> Result<(), String> {
        let key_len = u8::try_from(key.len())
            .map_err(|_| "Zone owner wire key exceeds 255 bytes".to_string())?;
        let metadata_start = u32::try_from(self.written)
            .map_err(|_| "Zone owner key arena offset exceeds 32 bits".to_string())?;
        let end = self.written + 3 + key.len();
        let hash = owner_hash(&self.index.hash_builder, key);
        let (Some(metadata), Some(slots)) = (
            Arc::get_mut(&mut self.index.metadata),
            Arc::get_mut(&mut self.index.slots),
        ) else {
            return Err("Zone owner index was shared before it was filled".to_string());
        };
        let entry = metadata
            .get_mut(self.written..end)
            .ok_or_else(|| "Zone owner key arena size overflowed".to_string())?;
        entry[0] = key_len;
        entry[1..3].copy_from_slice(&range.len.to_le_bytes());
        entry[3..].copy_from_slice(key);
        self.written = end;

        let mask = slots.len() - 1;
        let mut index = hash as usize & mask;
        loop {
            let slot = &mut slots[index];
            if slot.tag == 0 {
                *slot = OwnerSlot {
                    tag: OwnerIndex::tag_of(hash),
                    metadata_start,
                    record_start: range.start,
                };
                return Ok(());
            }
            index = (index + 1) & mask;
        }
    }

    fn finish(self) -> OwnerIndex {
        self.index
    }
}

/// Never returns 0.
pub(super) fn owner_hash(hash_builder: &RandomState, key: &[u8]) -> u64 {
    let mut hasher = hash_builder.build_hasher();
    hasher.write(key);
    hasher.finish().max(1)
}

impl OwnerIndex {
    fn tag_of(hash: u64) -> u32 {
        ((hash >> 32) as u32) | 1
    }

    fn hash(&self, key: &[u8]) -> u64 {
        owner_hash(&self.hash_builder, key)
    }

    /// Skips the 3-byte header in metadata.
    fn key_for_slot(&self, slot: &OwnerSlot) -> Option<&[u8]> {
        let start = slot.metadata_start as usize;
        let key_len = usize::from(*self.metadata.get(start)?);
        let key_start = start.checked_add(3)?;
        self.metadata
            .get(key_start..key_start.checked_add(key_len)?)
    }

    /// The count comes from metadata, the start from the slot.
    fn range_for_slot(&self, slot: &OwnerSlot) -> Option<RecordRange> {
        let start = slot.metadata_start as usize;
        let len = u16::from_le_bytes([
            *self.metadata.get(start.checked_add(1)?)?,
            *self.metadata.get(start.checked_add(2)?)?,
        ]);
        Some(RecordRange {
            start: slot.record_start,
            len,
        })
    }

    /// The query path's hottest lookup. Tags are compared first and only matching slots compare
    /// keys, so most collisions never touch metadata.
    fn get(&self, key: &[u8]) -> Option<RecordRange> {
        let hash = self.hash(key);
        let tag = Self::tag_of(hash);
        let mask = self.slots.len() - 1;
        let mut index = hash as usize & mask;
        loop {
            let slot = &self.slots[index];
            if slot.tag == 0 {
                return None;
            }
            if slot.tag == tag && self.key_for_slot(slot)? == key {
                return self.range_for_slot(slot);
            }
            index = (index + 1) & mask;
        }
    }

    pub(super) fn contains_key(&self, key: &[u8]) -> bool {
        self.get(key).is_some()
    }

    /// In slot order, not sorted.
    pub(super) fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.slots
            .iter()
            .filter(|slot| slot.tag != 0)
            .filter_map(|slot| self.key_for_slot(slot))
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

impl StoredRecord {
    /// Moves addresses and full records into their arenas.
    pub(super) fn from_record(
        record: Record,
        aaaa_arena: &mut Vec<std::net::Ipv6Addr>,
        other_arena: &mut Vec<Record>,
    ) -> Result<Self, String> {
        let ttl = record.ttl.min(STORED_TTL_MAX);
        match &record.rdata {
            RData::A(address) => Ok(Self {
                tagged: (STORED_TAG_A << STORED_TAG_SHIFT) | ttl,
                payload: u32::from(*address),
            }),
            RData::Aaaa(address) => {
                let address_index = u32::try_from(aaaa_arena.len())
                    .map_err(|_| "AAAA address arena offset exceeds 32 bits".to_string())?;
                aaaa_arena.push(*address);
                Ok(Self {
                    tagged: (STORED_TAG_AAAA << STORED_TAG_SHIFT) | ttl,
                    payload: address_index,
                })
            }
            _ => {
                let index = u32::try_from(other_arena.len())
                    .map_err(|_| "Record arena offset exceeds 32 bits".to_string())?;
                let rtype = u32::from(record.rtype.0);
                other_arena.push(record);
                Ok(Self {
                    tagged: (STORED_TAG_OTHER << STORED_TAG_SHIFT) | rtype,
                    payload: index,
                })
            }
        }
    }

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
    pub(super) fn full<'a>(&self, other_arena: &'a [Record]) -> Option<&'a Record> {
        (self.tag() == STORED_TAG_OTHER).then(|| other_arena.get(self.payload as usize))?
    }

    /// Attaches the owner name to rebuild a full record. Clones the name, so only response assembly
    /// calls it; the allocation-free path does not.
    pub(super) fn materialize(
        &self,
        owner: &Name,
        aaaa_arena: &[std::net::Ipv6Addr],
        other_arena: &[Record],
    ) -> Option<Record> {
        match self.tag() {
            STORED_TAG_A => Some(Record::new(
                owner.clone(),
                self.ttl(),
                RData::A(Ipv4Addr::from(self.payload)),
            )),
            STORED_TAG_AAAA => Some(Record::new(
                owner.clone(),
                self.ttl(),
                RData::Aaaa(*aaaa_arena.get(self.payload as usize)?),
            )),
            _ => Some(other_arena.get(self.payload as usize)?.clone()),
        }
    }
}

/// Borrows one RRset from an owner's records, which are sorted by type. A single-type owner, the
/// common case, is returned whole after checking the first and last; only mixed owners binary
/// search, so large A/AAAA RRsets are not walked twice.
///
/// Relies on from_flat_records sorting each owner's records by type number.
pub(super) fn stored_rrset(records: &[StoredRecord], rtype: RecordType) -> &[StoredRecord] {
    let Some(first) = records.first() else {
        return records;
    };
    if first.rtype() == rtype
        && (records.len() == 1 || records.last().is_some_and(|last| last.rtype() == rtype))
    {
        return records;
    }

    let start = records.partition_point(|record| record.rtype().0 < rtype.0);
    let Some(tail) = records.get(start..) else {
        return &[];
    };
    let len = tail.partition_point(|record| record.rtype() == rtype);
    &tail[..len]
}

/// Records must be in canonical order.
pub(super) fn owner_group_end(records: &[Record], start: usize) -> usize {
    let owner = &records[start].name;
    let mut end = start + 1;
    while end < records.len() && records[end].name.eq_ignore_case(owner) {
        end += 1;
    }
    end
}

/// Two passes: count owners and metadata length to allocate exactly, then fill. Growing while
/// filling would reallocate and copy repeatedly during load.
pub(super) fn build_owner_index(records: &[Record]) -> Result<OwnerIndex, String> {
    let mut owner_count = 0usize;
    let mut metadata_len = 0usize;
    let mut start = 0usize;
    while start < records.len() {
        let end = owner_group_end(records, start);
        if end - start > MAX_OWNER_RECORDS {
            return Err(format!(
                "One name has more records than allowed ({MAX_OWNER_RECORDS})"
            ));
        }
        let mut key = [0u8; 255];
        let key = records[start]
            .name
            .canonical_key_into(&mut key)
            .ok_or_else(|| "DNS owner name exceeds the maximum wire length".to_string())?;
        metadata_len = metadata_len
            .checked_add(
                key.len()
                    .checked_add(3)
                    .ok_or_else(|| "Zone owner key arena size overflowed".to_string())?,
            )
            .ok_or_else(|| "Zone owner key arena size overflowed".to_string())?;
        owner_count += 1;
        start = end;
    }

    let mut index = OwnerIndexBuilder::new(owner_count, metadata_len)?;
    let mut start = 0usize;
    while start < records.len() {
        let end = owner_group_end(records, start);
        let mut key = [0u8; 255];
        let key = records[start]
            .name
            .canonical_key_into(&mut key)
            .ok_or_else(|| "DNS owner name exceeds the maximum wire length".to_string())?;
        index.insert(
            key,
            RecordRange {
                start: u32::try_from(start)
                    .map_err(|_| "Zone record arena offset exceeds 32 bits".to_string())?,
                len: u16::try_from(end - start)
                    .map_err(|_| "Owner record count exceeds 16 bits".to_string())?,
            },
        )?;
        start = end;
    }
    Ok(index.finish())
}

/// Load-time lookup over the original records, before conversion to stored form.
pub(super) fn full_records_for_key<'a>(
    records: &'a [Record],
    index: &OwnerIndex,
    key: &[u8],
) -> Option<&'a [Record]> {
    let range = index.get(key)?;
    let start = range.start as usize;
    records.get(start..start.checked_add(range.len as usize)?)
}

/// Load-time walk over the original records grouped by owner.
pub(super) fn full_record_groups<'a>(
    records: &'a [Record],
    index: &'a OwnerIndex,
) -> impl Iterator<Item = (&'a [u8], &'a [Record])> + 'a {
    index.keys().filter_map(move |key| {
        full_records_for_key(records, index, key).map(|owner_records| (key, owner_records))
    })
}

impl Zone {
    /// Builds the key in a stack buffer, without allocating.
    pub(super) fn owner(&self, name: &Name) -> Option<&[StoredRecord]> {
        let mut key = [0u8; 255];
        self.records_for_key(name.canonical_key_into(&mut key)?)
    }

    pub(super) fn records_for_key(&self, key: &[u8]) -> Option<&[StoredRecord]> {
        let range = self.records.get(key)?;
        let start = range.start as usize;
        let end = start.checked_add(range.len as usize)?;
        self.record_arena.get(start..end)
    }

    /// Denial records are always stored in full, never compact.
    pub(super) fn record_at(&self, location: &RecordLocation) -> Option<&Record> {
        self.records_for_key(&location.owner)
            .and_then(|records| records.get(location.offset))
            .and_then(|record| record.full(&self.other_arena))
    }

    pub(super) fn of_type(
        &self,
        recs: &[StoredRecord],
        qtype: RecordType,
        owner: &Name,
    ) -> Vec<Record> {
        stored_rrset(recs, qtype)
            .iter()
            .filter_map(|record| record.materialize(owner, &self.aaaa_arena, &self.other_arena))
            .collect()
    }

    /// 0 for a name without flags.
    pub(super) fn name_flag(&self, key: &[u8]) -> u8 {
        self.name_flags
            .as_deref()
            .and_then(|flags| flags.get(key))
            .copied()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests;
