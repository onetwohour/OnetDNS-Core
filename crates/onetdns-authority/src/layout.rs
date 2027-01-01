use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;

use onetdns_proto::canonical::{same_owner, same_rrset};
use onetdns_proto::labels::{shared_suffix_len, split_name};
use onetdns_proto::rdata::WireRecord;
use onetdns_proto::{Name, RData, Record, RecordType};

use super::Zone;

/// An ANY answer holds every record of its owner.
pub(super) const MAX_OWNER_RECORDS: usize = onetdns_proto::message::MAX_RESPONSE_RECORDS;

pub(super) const WILDCARD_LABEL: [u8; 2] = [1, b'*'];

const SYNTHESIZES: u16 = 1 << 15;
const DELEGATED: u16 = 1 << 14;
const HASHED: u16 = 1 << 13;
const COUNT: u16 = HASHED - 1;
const _: () = assert!(MAX_OWNER_RECORDS <= COUNT as usize);

const HEADER_LEN: usize = 3;

pub(super) fn shared<T: Copy>(empty: T, count: usize, items: impl Iterator<Item = T>) -> Arc<[T]> {
    let mut shared: Arc<[T]> = std::iter::repeat_n(empty, count).collect();
    for (slot, item) in Arc::make_mut(&mut shared).iter_mut().zip(items) {
        *slot = item;
    }
    shared
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Place {
    name: u32,
    records: u32,
}

/// 12 bytes, so several fit in a cache line.
#[derive(Clone, Copy, Default)]
struct NameSlot {
    /// Upper hash bits with the low bit set, since 0 marks an empty slot.
    tag: u32,
    place: Place,
}

fn records_of<T>(place: Place, count: u16, records: &[T]) -> Option<&[T]> {
    let start = place.records as usize;
    records.get(start..start.checked_add(usize::from(count & COUNT))?)
}

#[derive(Clone)]
pub(super) struct NameIndex {
    slots: Arc<[NameSlot]>,
    metadata: Arc<[u8]>,
    hash_builder: RandomState,
    deepest: usize,
}

#[derive(Default)]
pub(super) struct IndexSize {
    names: usize,
    metadata: usize,
    deepest: usize,
}

impl IndexSize {
    pub(super) fn of(records: &[Record], apex: &[u8]) -> Result<Self, String> {
        let mut size = Self::default();
        each_name(records, apex, |key, _| {
            size.names += 1;
            size.metadata += HEADER_LEN + key.len();
            let (mut at, mut depth) = (0, 0);
            while key.len() - at > apex.len() {
                at += usize::from(key[at]) + 1;
                depth += 1;
            }
            size.deepest = size.deepest.max(depth);
        })?;
        addressable(size.metadata.max(records.len()))?;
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

fn addressable(bytes: usize) -> Result<(), String> {
    let place = u32::try_from(bytes);
    place.map_err(|_| "The zone has more records than its index can address")?;
    Ok(())
}

fn each_name(
    records: &[Record],
    apex: &[u8],
    mut each: impl FnMut(&[u8], u16),
) -> Result<(), String> {
    let (mut previous, mut current) = (&mut [0u8; 255], &mut [0u8; 255]);
    previous[..apex.len()].copy_from_slice(apex);
    let mut previous_len = apex.len();
    let mut cut: Option<usize> = None;
    let mut owners = records.chunk_by(same_owner).peekable();
    while let Some(owned) = owners.next() {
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
        cut = cut.filter(|&cut| known >= cut);
        let delegated = |cut: Option<usize>| cut.map_or(0, |_| DELEGATED);
        for &at in above[..count].iter().rev() {
            each(&key[usize::from(at)..], delegated(cut));
        }
        let has = |rtype| !full_rrset(owned, rtype).is_empty();
        if cut.is_none() && key.len() > apex.len() && has(RecordType::NS) {
            cut = Some(key.len());
        }
        let synthesizes = if has(RecordType::DNAME) {
            SYNTHESIZES
        } else {
            0
        };
        let is_above = |next: &&[Record]| next[0].name.ends_with_ignore_case(name);
        let hashed = if is_hashed(owned) && !owners.peek().is_some_and(is_above) {
            HASHED
        } else {
            0
        };
        each(
            key,
            owned.len() as u16 | synthesizes | delegated(cut) | hashed,
        );
        previous_len = key.len();
        std::mem::swap(&mut previous, &mut current);
    }
    Ok(())
}

/// RFC 5155: a name that holds nothing else answers as if it did not exist.
pub(super) fn is_hashed(owned: &[Record]) -> bool {
    let of_chain = |record: &Record| matches!(record.rtype, RecordType::NSEC3 | RecordType::RRSIG);
    !full_rrset(owned, RecordType::NSEC3).is_empty() && owned.iter().all(of_chain)
}

fn metadata_at(metadata: &[u8], at: usize) -> Option<(&[u8], u16)> {
    let (&[len, low, high], rest) = metadata.get(at..)?.split_first_chunk::<HEADER_LEN>()?;
    let key = rest.get(..usize::from(len))?;
    Some((key, u16::from_le_bytes([low, high])))
}

pub(super) fn owner_hash(hash_builder: &RandomState, key: &[u8]) -> u64 {
    let mut hasher = hash_builder.build_hasher();
    hasher.write(key);
    hasher.finish().max(1)
}

impl NameIndex {
    pub(super) fn build(records: &[Record], apex: &[u8], size: &IndexSize) -> Result<Self, String> {
        let mut index = Self {
            slots: std::iter::repeat_n(NameSlot::default(), size.slots()).collect(),
            metadata: std::iter::repeat_n(0, size.metadata).collect(),
            hash_builder: RandomState::new(),
            deepest: size.deepest,
        };
        let slots = Arc::make_mut(&mut index.slots);
        let metadata = Arc::make_mut(&mut index.metadata);
        let hash_builder = &index.hash_builder;
        let mask = slots.len() - 1;
        let mut place = Place::default();
        each_name(records, apex, |key, count| {
            if key.starts_with(&WILDCARD_LABEL) {
                let parent = &key[WILDCARD_LABEL.len()..];
                let hash = owner_hash(hash_builder, parent);
                if let Some((parent, _)) = find(slots, metadata, hash, parent) {
                    let high = parent.name as usize + HEADER_LEN - 1;
                    metadata[high] |= (SYNTHESIZES >> 8) as u8;
                }
            }
            let entry = &mut metadata[place.name as usize..][..HEADER_LEN + key.len()];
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
                place,
            };
            place = after(place, key, count);
        })?;
        Ok(index)
    }

    fn get(&self, key: &[u8]) -> Option<(Place, u16)> {
        let hash = owner_hash(&self.hash_builder, key);
        find(&self.slots, &self.metadata, hash, key)
    }

    pub(super) fn key(&self, place: Place) -> &[u8] {
        metadata_at(&self.metadata, place.name as usize).map_or(&[], |(key, _)| key)
    }

    pub(super) fn deepest(&self) -> usize {
        self.deepest
    }

    pub(super) fn apex(&self) -> &[u8] {
        self.key(Place::default())
    }

    pub(super) fn records_at<'a>(
        &self,
        records: &'a [Record],
        name: &Name,
    ) -> Option<(usize, &'a [Record])> {
        let mut key = [0u8; 255];
        let (place, count) = self.get(name.canonical_key_into(&mut key)?)?;
        let records = records_of(place, count, records)?;
        Some((place.records as usize, records))
    }

    pub(super) fn owners<'a, T>(
        &'a self,
        records: &'a [T],
    ) -> impl Iterator<Item = (Place, &'a [u8], &'a [T])> {
        let mut next = Place::default();
        std::iter::from_fn(move || {
            let place = next;
            let (key, count) = metadata_at(&self.metadata, place.name as usize)?;
            next = after(place, key, count);
            Some((place, key, records_of(place, count, records)?))
        })
        .filter(|(_, _, records)| !records.is_empty())
    }
}

fn after(place: Place, key: &[u8], count: u16) -> Place {
    Place {
        name: place.name + (HEADER_LEN + key.len()) as u32,
        records: place.records + u32::from(count & COUNT),
    }
}

fn tag_of(hash: u64) -> u32 {
    ((hash >> 32) as u32) | 1
}

fn find(slots: &[NameSlot], metadata: &[u8], hash: u64, key: &[u8]) -> Option<(Place, u16)> {
    let tag = tag_of(hash);
    let mask = slots.len() - 1;
    let mut index = hash as usize & mask;
    loop {
        let slot = &slots[index];
        if slot.tag == 0 {
            return None;
        }
        if slot.tag == tag {
            let (held, count) = metadata_at(metadata, slot.place.name as usize)?;
            if held == key {
                return Some((slot.place, count));
            }
        }
        index = (index + 1) & mask;
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct StoredRecord {
    /// Top 2 bits are the kind, the rest the TTL, or the record type for Other.
    tagged: u32,
    payload: [u8; 4],
}

const STORED_TAG_SHIFT: u32 = 30;
pub(super) const STORED_TAG_A: u32 = 0;
pub(super) const STORED_TAG_AAAA: u32 = 1;
const STORED_TAG_OTHER: u32 = 2;
const STORED_VALUE_MASK: u32 = (1 << STORED_TAG_SHIFT) - 1;

/// RFC 2181 leaves TTLs 31 bits, and the kind takes one of them.
const STORED_TTL_MAX: u32 = STORED_VALUE_MASK;

const REPEATS_TARGET: u32 = 1 << 16;

const DATA_HEAD: usize = 6;

pub(super) fn target_offset(rtype: RecordType) -> Option<usize> {
    match rtype {
        RecordType::NS => Some(0),
        RecordType::MX | RecordType::SVCB | RecordType::HTTPS => Some(2),
        RecordType::SRV => Some(6),
        _ => None,
    }
}

pub(super) fn additional_target<'a>(
    rtype: RecordType,
    owner: &'a [u8],
    rdata: &'a [u8],
) -> Option<&'a [u8]> {
    let (target, _) = split_name(rdata.get(target_offset(rtype)?..)?)?;
    // RFC 9460: the root stands for the owner.
    let own = matches!(rtype, RecordType::SVCB | RecordType::HTTPS) && target.len() == 1;
    Some(if own { owner } else { target })
}

fn mark_repeated_targets(records: &[Record], stored: &mut [StoredRecord], data: &[u8]) {
    let mut seen = HashSet::new();
    let mut at = 0;
    for rrset in records.chunk_by(same_rrset) {
        let stored = &mut stored[at..at + rrset.len()];
        at += rrset.len();
        // Two NS records with one target would be the same record.
        if rrset.len() == 1 || rrset[0].rtype == RecordType::NS {
            continue;
        }
        seen.clear();
        let owner = rrset[0].name.as_uncompressed_wire();
        for record in stored {
            let (_, rdata) = record.read(data);
            let Some(target) = additional_target(record.rtype(), owner, rdata) else {
                break;
            };
            if !seen.insert(target.to_ascii_lowercase()) {
                record.tagged |= REPEATS_TARGET;
            }
        }
    }
}

pub(super) fn data_bytes(records: &[Record]) -> Result<usize, String> {
    let mut total = 0;
    for record in records {
        let mut len = 0;
        record.rdata.for_each_part(|part| len += part.len());
        if len > usize::from(u16::MAX) {
            let owner = record.name.to_ascii_lower();
            return Err(format!("Record data exceeds 65,535 bytes: {owner}"));
        }
        total += match record.rdata {
            RData::A(_) => 0,
            RData::Aaaa(_) => len,
            _ => DATA_HEAD + len,
        };
    }
    addressable(total)?;
    Ok(total)
}

pub(super) fn stored(records: &[Record], bytes: usize) -> (Arc<[StoredRecord]>, Arc<[u8]>) {
    let mut data: Arc<[u8]> = std::iter::repeat_n(0, bytes).collect();
    let block = Arc::make_mut(&mut data);
    let mut end = 0;
    let mut push = |bytes: &[u8]| {
        block[end..end + bytes.len()].copy_from_slice(bytes);
        end += bytes.len();
        end
    };
    let entries = records.iter().map(|record| {
        let ttl = record.ttl.min(STORED_TTL_MAX);
        let (tag, value, payload) = match &record.rdata {
            RData::A(address) => (STORED_TAG_A, ttl, address.octets()),
            RData::Aaaa(address) => {
                let start = push(&[]) as u32;
                push(&address.octets());
                (STORED_TAG_AAAA, ttl, start.to_ne_bytes())
            }
            rdata => {
                let start = push(&[]) as u32;
                let mut len = 0;
                rdata.for_each_part(|part| len += part.len());
                push(&record.ttl.to_be_bytes());
                push(&(len as u16).to_be_bytes());
                rdata.for_each_part(|part| {
                    push(part);
                });
                let rtype = u32::from(record.rtype.0);
                (STORED_TAG_OTHER, rtype, start.to_ne_bytes())
            }
        };
        StoredRecord {
            tagged: tag << STORED_TAG_SHIFT | value,
            payload,
        }
    });
    let mut stored = shared(StoredRecord::default(), records.len(), entries);
    mark_repeated_targets(records, Arc::make_mut(&mut stored), &data);
    (stored, data)
}

impl StoredRecord {
    pub(super) fn tag(&self) -> u32 {
        self.tagged >> STORED_TAG_SHIFT
    }

    pub(super) fn rtype(&self) -> RecordType {
        match self.tag() {
            STORED_TAG_A => RecordType::A,
            STORED_TAG_AAAA => RecordType::AAAA,
            _ => RecordType(self.tagged as u16),
        }
    }

    pub(super) fn repeats_target(&self) -> bool {
        self.tag() == STORED_TAG_OTHER && self.tagged & REPEATS_TARGET != 0
    }

    pub(super) fn read<'a>(&'a self, data: &'a [u8]) -> (u32, &'a [u8]) {
        let ttl = self.tagged & STORED_VALUE_MASK;
        let rest = || &data[u32::from_ne_bytes(self.payload) as usize..];
        match self.tag() {
            STORED_TAG_A => (ttl, &self.payload),
            STORED_TAG_AAAA => (ttl, &rest()[..16]),
            _ => {
                let (&[t0, t1, t2, t3, l0, l1], rest) = rest()
                    .split_first_chunk::<DATA_HEAD>()
                    .expect("every record's data follows its TTL and length");
                let len = usize::from(u16::from_be_bytes([l0, l1]));
                (u32::from_be_bytes([t0, t1, t2, t3]), &rest[..len])
            }
        }
    }
}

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
    pub(super) place: Place,
    pub(super) records: &'a [StoredRecord],
    count: u16,
}

impl Node<'_> {
    pub(super) fn synthesizes(&self) -> bool {
        self.count & SYNTHESIZES != 0
    }

    pub(super) fn is_delegated(&self) -> bool {
        self.count & DELEGATED != 0
    }

    pub(super) fn is_hashed(&self) -> bool {
        self.count & HASHED != 0
    }

    pub(super) fn has(&self, rtype: RecordType) -> bool {
        !stored_rrset(self.records, rtype).is_empty()
    }
}

impl Zone {
    pub(super) fn node(&self, key: &[u8]) -> Option<Node<'_>> {
        let (place, count) = self.names.get(key)?;
        self.node_of(place, count)
    }

    pub(super) fn node_at(&self, place: Place) -> Option<Node<'_>> {
        let (_, count) = metadata_at(&self.names.metadata, place.name as usize)?;
        self.node_of(place, count)
    }

    fn node_of(&self, place: Place, count: u16) -> Option<Node<'_>> {
        Some(Node {
            place,
            records: records_of(place, count, &self.records)?,
            count,
        })
    }

    pub(super) fn owner(&self, name: &Name) -> Option<&[StoredRecord]> {
        let mut key = [0u8; 255];
        Some(self.node(name.canonical_key_into(&mut key)?)?.records)
    }

    pub(super) fn owners(&self) -> impl Iterator<Item = (&[u8], &[StoredRecord])> {
        self.names
            .owners(&self.records)
            .map(|(_, key, records)| (key, records))
    }

    pub(super) fn on_wire<'a>(
        &'a self,
        owner: &'a [u8],
        record: &'a StoredRecord,
    ) -> WireRecord<'a> {
        let (ttl, rdata) = record.read(&self.data);
        WireRecord {
            owner,
            rtype: record.rtype(),
            ttl,
            rdata,
        }
    }

    pub(super) fn at_name(&self, record: &StoredRecord, owner: &Name) -> Option<Record> {
        let (ttl, rdata) = record.read(&self.data);
        let rdata = match record.rtype() {
            // The zone also holds it in parts, whose names a copy shares.
            RecordType::SOA => RData::soa(self.soa.clone()),
            rtype => RData::from_uncompressed_wire(rtype, rdata).ok()?,
        };
        Some(Record::new(owner.clone(), ttl, rdata))
    }
}

#[cfg(test)]
#[path = "../tests/unit/layout.rs"]
mod tests;
