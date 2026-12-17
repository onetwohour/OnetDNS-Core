//! Building a zone from records, and the checks that data from every source goes through.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use onetdns_proto::name::parent_canonical_key;
use onetdns_proto::{DnsClass, Name, RData, Record, RecordType, Soa};

use super::budget::ZONE_RECORDS;
use super::layout::{
    build_owner_index, full_record_groups, full_records_for_key, owner_group_end, OwnerIndex,
    RecordLocation, StoredRecord, NAME_EXISTS, NAME_HAS_DNAME, NAME_HAS_WILDCARD,
};
use super::{is_subdomain_or_eq, Zone};

/// Keeps one of each set of records with equal owner, type, class, and data. RFC 2181 says such
/// duplicates are meaningless and servers should suppress them; kept, they inflate answers, and in
/// signed zones the set the signature covers differs from the set sent, breaking validation.
/// `records` must be sorted by owner; returns the number removed.
fn drop_duplicate_records(records: &mut Vec<Record>) -> usize {
    let mut seen: HashSet<(u16, u16, Vec<u8>)> = HashSet::new();
    let mut keep = vec![true; records.len()];
    let mut dropped = 0usize;
    let mut start = 0usize;
    while start < records.len() {
        let end = owner_group_end(records, start);
        if end - start > 1 {
            seen.clear();
            for (index, record) in records[start..end].iter().enumerate() {
                let mut writer = onetdns_proto::Writer::new();
                record.rdata.encode(&mut writer);
                if writer.error().is_some() {
                    continue;
                }
                if !seen.insert((record.rtype.0, record.class.0, writer.buf)) {
                    keep[start + index] = false;
                    dropped += 1;
                }
            }
        }
        start = end;
    }
    if dropped > 0 {
        let mut index = 0usize;
        records.retain(|_| {
            let wanted = keep[index];
            index += 1;
            wanted
        });
    }
    dropped
}

/// Makes each RRset's TTLs equal at load, as RFC 2181 requires. Doing it once here gives
/// structured answers, compact storage, the wire fast path, and transfer templates the same value.
fn normalize_owner_group_ttls(records: &mut [Record]) {
    let mut start = 0usize;
    while start < records.len() {
        let end = owner_group_end(records, start);
        onetdns_proto::normalize_ttls(&mut records[start..end]);
        start = end;
    }
}

impl Zone {
    /// Checks that each map key matches its records' owner name; an index built over a mismatch
    /// would answer with the wrong records.
    pub fn new(
        origin: Name,
        soa: Soa,
        soa_ttl: u32,
        records: HashMap<String, Vec<Record>>,
    ) -> Result<Self, String> {
        if records.iter().any(|(key, owner_records)| {
            owner_records.is_empty()
                || owner_records.iter().any(|record| {
                    key != &record.name.to_ascii_lower()
                        || !is_subdomain_or_eq(&record.name, &origin)
                })
        }) {
            return Err("Owner outside the zone, or the owner index does not match".to_string());
        }
        let mut canonical_records = HashMap::with_capacity(records.len());
        for owner_records in records.into_values() {
            let owner = owner_records[0].name.canonical_key();
            let mut exact = Vec::with_capacity(owner_records.len());
            exact.extend(owner_records);
            canonical_records.insert(owner, exact);
        }
        Self::from_canonical_records(origin, soa, soa_ttl, canonical_records)
    }

    fn from_canonical_records(
        origin: Name,
        soa: Soa,
        soa_ttl: u32,
        canonical_records: HashMap<Vec<u8>, Vec<Record>>,
    ) -> Result<Self, String> {
        let Some(total_records) = canonical_records
            .values()
            .try_fold(0usize, |total, owner| total.checked_add(owner.len()))
        else {
            return Err(format!(
                "The zone has more records than allowed ({ZONE_RECORDS})"
            ));
        };
        if total_records > ZONE_RECORDS {
            return Err(format!(
                "The zone has more records than allowed ({ZONE_RECORDS})"
            ));
        }
        let mut records = Vec::with_capacity(total_records);
        for owner_records in canonical_records.into_values() {
            records.extend(owner_records);
        }
        Self::from_flat_records(origin, soa, soa_ttl, records)
    }

    /// Every load path ends here. Fails when the apex has no NS or an owner lies outside the zone.
    /// The result is immutable; queries only read it.
    #[expect(clippy::too_many_lines)]
    pub(super) fn from_flat_records(
        origin: Name,
        soa: Soa,
        soa_ttl: u32,
        mut full_records: Vec<Record>,
    ) -> Result<Self, String> {
        if full_records.len() > ZONE_RECORDS {
            return Err(format!(
                "The zone has more records than allowed ({ZONE_RECORDS})"
            ));
        }
        if full_records
            .iter()
            .any(|record| !is_subdomain_or_eq(&record.name, &origin))
        {
            return Err("Owner outside the zone, or the owner index does not match".to_string());
        }
        full_records.sort_unstable_by(|left, right| {
            left.name
                .canonical_cmp(&right.name)
                .then_with(|| left.rtype.0.cmp(&right.rtype.0))
        });
        // TTLs first: only after RFC 2181 makes an RRset's TTLs equal are records that match in
        // everything else true duplicates.
        normalize_owner_group_ttls(&mut full_records);
        let duplicates = drop_duplicate_records(&mut full_records);
        if duplicates > 0 {
            onetdns_core::info!(
                event = "zone.duplicate_records_dropped",
                zone = %origin.to_ascii_lower(),
                count = duplicates,
                "Kept only one of several identical records"
            );
        }
        let soa_ttl = if soa_ttl > onetdns_proto::MAX_TTL {
            0
        } else {
            soa_ttl
        };
        let records = build_owner_index(&full_records)?;
        let mut origin_storage = [0u8; 255];
        let origin_key = origin
            .canonical_key_into(&mut origin_storage)
            .ok_or_else(|| "DNS zone origin exceeds the maximum wire length".to_string())?;
        if !full_records_for_key(&full_records, &records, origin_key)
            .is_some_and(|apex| apex.iter().any(|record| record.rtype == RecordType::NS))
        {
            return Err("The zone apex has no NS record".to_string());
        }
        validate_zone_records(&origin, &full_records, &records)?;
        let mut name_flags = HashMap::new();
        for (_, owner_records) in full_record_groups(&full_records, &records) {
            let owner = &owner_records[0].name;
            for labels in origin.num_labels()..=owner.num_labels() {
                let mut storage = [0u8; 255];
                let Some(key) = owner.suffix(labels).canonical_key_into(&mut storage) else {
                    return Err("DNS owner name exceeds the maximum wire length".to_string());
                };
                if !records.contains_key(key) {
                    *name_flags.entry(key.to_vec()).or_default() |= NAME_EXISTS;
                }
            }
        }
        let has_delegations =
            full_record_groups(&full_records, &records).any(|(owner, owner_records)| {
                owner != origin_key
                    && owner_records
                        .iter()
                        .any(|record| record.rtype == RecordType::NS)
            });
        for (owner, owner_records) in full_record_groups(&full_records, &records) {
            if owner.starts_with(&[1, b'*']) {
                let parent = parent_canonical_key(owner)
                    .ok_or_else(|| "A wildcard owner has no parent name".to_string())?;
                *name_flags.entry(parent.to_vec()).or_default() |= NAME_HAS_WILDCARD;
            }
            if owner_records
                .iter()
                .any(|record| record.rtype == RecordType::DNAME)
            {
                *name_flags.entry(owner.to_vec()).or_default() |= NAME_HAS_DNAME;
            }
        }
        let simple_nxdomain = !has_delegations && name_flags.is_empty();
        let mut denial_index: HashMap<RecordType, Vec<RecordLocation>> = HashMap::new();
        for (owner, owner_records) in full_record_groups(&full_records, &records) {
            for (offset, record) in owner_records.iter().enumerate() {
                if matches!(record.rtype, RecordType::NSEC | RecordType::NSEC3) {
                    denial_index
                        .entry(record.rtype)
                        .or_default()
                        .push(RecordLocation {
                            owner: owner.to_vec(),
                            offset,
                        });
                }
            }
        }
        for locations in denial_index.values_mut() {
            locations.sort_by(|left, right| {
                let left = full_records_for_key(&full_records, &records, &left.owner)
                    .and_then(|owner| owner.get(left.offset));
                let right = full_records_for_key(&full_records, &records, &right.owner)
                    .and_then(|owner| owner.get(right.offset));
                match (left, right) {
                    (Some(left), Some(right)) => left.name.canonical_cmp(&right.name),
                    (Some(_), None) => Ordering::Greater,
                    (None, Some(_)) => Ordering::Less,
                    (None, None) => Ordering::Equal,
                }
            });
        }
        let aaaa_count = full_records
            .iter()
            .filter(|record| record.rtype == RecordType::AAAA)
            .count();
        let mut aaaa_arena = Vec::with_capacity(aaaa_count);
        let mut other_arena = Vec::new();
        let mut record_arena = Vec::with_capacity(full_records.len());
        let footprint =
            size_of::<Zone>() + full_records.iter().map(Record::footprint).sum::<usize>();
        for record in full_records {
            record_arena.push(StoredRecord::from_record(
                record,
                &mut aaaa_arena,
                &mut other_arena,
            )?);
        }
        Ok(Zone {
            origin,
            soa,
            soa_ttl,
            records,
            record_arena: record_arena.into(),
            aaaa_arena: aaaa_arena.into(),
            other_arena: other_arena.into(),
            name_flags: (!name_flags.is_empty()).then(|| Arc::new(name_flags)),
            has_delegations,
            simple_nxdomain,
            denial_index: Arc::new(denial_index),
            axfr_wire: Arc::new(OnceLock::new()),
            digest: None,
            source_name: None,
            footprint,
        })
    }

    /// Builds a zone from transferred records. A transfer starts and ends with SOA, so the two must
    /// match and one is dropped; a mismatch means the zone changed mid-transfer. Any owner outside
    /// the zone is rejected, so a peer cannot slip foreign names into its zone.
    pub fn from_records(mut records: Vec<Record>) -> Result<Zone, String> {
        if records.len() > ZONE_RECORDS {
            return Err(format!(
                "The zone has more records than allowed ({ZONE_RECORDS})"
            ));
        }
        let soa_records: Vec<&Record> = records
            .iter()
            .filter(|record| record.rtype == RecordType::SOA)
            .collect();
        let soa_rec = *soa_records
            .first()
            .ok_or_else(|| "AXFR response has no SOA record".to_string())?;
        let RData::Soa(soa) = &soa_rec.rdata else {
            return Err("Malformed SOA RDATA".to_string());
        };
        let origin = soa_rec.name.clone();

        if soa_records.len() > 2
            || soa_records
                .iter()
                .any(|record| !record.name.eq_ignore_case(&origin) || record.rdata != soa_rec.rdata)
        {
            return Err("AXFR contains differing or too many SOA records".to_string());
        }
        if records
            .iter()
            .any(|record| !is_subdomain_or_eq(&record.name, &origin))
        {
            return Err("AXFR contains an owner outside the zone".to_string());
        }
        if !records
            .iter()
            .any(|record| record.name.eq_ignore_case(&origin) && record.rtype == RecordType::NS)
        {
            return Err("The zone apex has no NS record".to_string());
        }

        let soa_ttl = soa_rec.ttl;
        let soa = soa.as_ref().clone();
        let mut kept_soa = false;
        records.retain(|record| {
            if record.rtype == RecordType::SOA {
                if kept_soa {
                    return false;
                }
                kept_soa = true;
            }
            true
        });
        Self::from_flat_records(origin, soa, soa_ttl, records)
    }
}

/// IN data only. A meta type stored in a zone would go out in answers and transfers, where it means
/// something about the message instead.
fn storable(record: &Record) -> Result<(), String> {
    if record.class != DnsClass::IN {
        return Err("Authoritative records in classes other than IN are not supported".to_string());
    }
    if !record.rtype.is_data() {
        return Err(format!(
            "TYPE{} is not a data type: {}",
            record.rtype.0,
            record.name.to_ascii_lower()
        ));
    }
    Ok(())
}

/// Catches violations across the whole zone at load, so the query path never has to handle them:
/// CNAME beside other data leaves the answer undefined, two DNAMEs send one name two ways, and
/// mixed NSEC3 parameters make validators reject denial proofs. Any violation fails the load, so a
/// partly broken zone is never served.
#[expect(clippy::too_many_lines)]
fn validate_zone_records(
    origin: &Name,
    records: &[Record],
    index: &OwnerIndex,
) -> Result<(), String> {
    records.iter().try_for_each(storable)?;
    let mut nsec3_parameters: Option<(u8, u16, Vec<u8>)> = None;
    for (_, owner_records) in full_record_groups(records, index) {
        let cnames: Vec<&Record> = owner_records
            .iter()
            .filter(|record| record.rtype == RecordType::CNAME)
            .collect();
        if let Some(first) = cnames.first() {
            if cnames
                .iter()
                .any(|record| record.rdata != first.rdata || record.ttl != first.ttl)
            {
                return Err(format!(
                    "Conflicting CNAME targets: {}",
                    first.name.to_ascii_lower()
                ));
            }
            if owner_records.iter().any(|record| {
                !matches!(
                    record.rtype,
                    RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
                )
            }) {
                return Err(format!(
                    "CNAME coexists with other data: {}",
                    first.name.to_ascii_lower()
                ));
            }
        }

        let dnames: Vec<&Record> = owner_records
            .iter()
            .filter(|record| record.rtype == RecordType::DNAME)
            .collect();
        if let Some(first) = dnames.first() {
            if dnames.len() != 1 {
                return Err(format!(
                    "Multiple DNAME records: {}",
                    first.name.to_ascii_lower()
                ));
            }
            if !first.name.eq_ignore_case(origin)
                && owner_records
                    .iter()
                    .any(|record| record.rtype == RecordType::NS)
            {
                return Err(format!(
                    "Non-apex DNAME coexists with NS: {}",
                    first.name.to_ascii_lower()
                ));
            }
        }

        for record in owner_records
            .iter()
            .filter(|record| record.rtype == RecordType::NSEC3)
        {
            let metadata = parse_nsec3_metadata(record)?;
            if metadata.hash_algorithm != 1 {
                return Err(format!(
                    "Unsupported NSEC3 hash algorithm {}: {}",
                    metadata.hash_algorithm,
                    record.name.to_ascii_lower()
                ));
            }
            if metadata.flags & !1 != 0 {
                return Err(format!(
                    "Invalid NSEC3 flags: {}",
                    record.name.to_ascii_lower()
                ));
            }
            if metadata.iterations != 0 {
                return Err(format!(
                    "NSEC3 iterations must be 0 per RFC 9276: {}",
                    record.name.to_ascii_lower()
                ));
            }
            if record.name.num_labels() != origin.num_labels() + 1
                || !record
                    .name
                    .suffix(origin.num_labels())
                    .eq_ignore_case(origin)
                || !record
                    .name
                    .labels()
                    .first()
                    .is_some_and(is_sha1_nsec3_owner)
            {
                return Err(format!(
                    "Invalid NSEC3 owner name: {}",
                    record.name.to_ascii_lower()
                ));
            }

            let parameters = (
                metadata.hash_algorithm,
                metadata.iterations,
                metadata.salt.to_vec(),
            );
            if nsec3_parameters
                .as_ref()
                .is_some_and(|expected| expected != &parameters)
            {
                return Err(
                    "NSEC3 hash algorithm, iterations, or salt differ within one zone".to_string(),
                );
            }
            nsec3_parameters.get_or_insert(parameters);
        }
    }

    let dname_owners: HashSet<Vec<u8>> = full_record_groups(records, index)
        .filter(|(_, owner_records)| {
            owner_records
                .iter()
                .any(|record| record.rtype == RecordType::DNAME)
        })
        .map(|(_, owner_records)| owner_records[0].name.canonical_key())
        .collect();
    for (_, owner_records) in full_record_groups(records, index) {
        let owner = &owner_records[0].name;
        for labels in origin.num_labels()..owner.num_labels() {
            let ancestor = owner.suffix(labels);
            if dname_owners.contains(&ancestor.canonical_key()) {
                return Err(format!(
                    "Data exists below a DNAME: {}",
                    owner.to_ascii_lower()
                ));
            }
        }
    }

    let mut cname_states = HashMap::<Vec<u8>, u8>::new();
    for (owner, owner_records) in full_record_groups(records, index) {
        if !owner_records
            .iter()
            .any(|record| record.rtype == RecordType::CNAME)
        {
            continue;
        }
        if cname_states.get(owner).copied() == Some(2) {
            continue;
        }

        let mut current = owner.to_vec();
        let mut path = Vec::new();
        loop {
            match cname_states.get(&current).copied() {
                Some(1) => {
                    let owner = full_records_for_key(records, index, &current)
                        .and_then(|owner_records| owner_records.first())
                        .map(|record| record.name.to_ascii_lower())
                        .unwrap_or_else(|| "<binary-name>".to_string());
                    return Err(format!("CNAME loop: {owner}"));
                }
                Some(2) => break,
                _ => {}
            }

            cname_states.insert(current.clone(), 1);
            path.push(current.clone());
            let Some(next_records) = full_records_for_key(records, index, &current) else {
                break;
            };
            let Some(RData::Cname(next)) = next_records
                .iter()
                .find_map(|record| (record.rtype == RecordType::CNAME).then_some(&record.rdata))
            else {
                break;
            };
            current = next.canonical_key();
        }

        for name in path {
            cname_states.insert(name, 2);
        }
    }
    Ok(())
}

/// The NSEC3 parameters validation needs.
struct Nsec3Metadata<'a> {
    hash_algorithm: u8,
    /// Only the opt-out bit may be set.
    flags: u8,
    iterations: u16,
    salt: &'a [u8],
}

/// Follows each length field with bounds checks. A next-hash length other than SHA-1's 20 is not a
/// form this server handles.
fn parse_nsec3_metadata(record: &Record) -> Result<Nsec3Metadata<'_>, String> {
    let RData::Unknown(50, raw) = &record.rdata else {
        return Err(format!(
            "Malformed NSEC3 RDATA: {}",
            record.name.to_ascii_lower()
        ));
    };
    if raw.len() < 6 {
        return Err(format!(
            "Truncated NSEC3 RDATA: {}",
            record.name.to_ascii_lower()
        ));
    }

    let salt_len = usize::from(raw[4]);
    let hash_len_offset = 5usize
        .checked_add(salt_len)
        .filter(|offset| *offset < raw.len())
        .ok_or_else(|| format!("Truncated NSEC3 salt: {}", record.name.to_ascii_lower()))?;
    let hash_len = usize::from(raw[hash_len_offset]);
    if hash_len != 20 {
        return Err(format!(
            "NSEC3 SHA-1 next hash length must be 20: {}",
            record.name.to_ascii_lower()
        ));
    }
    let bitmap_offset = hash_len_offset
        .checked_add(1 + hash_len)
        .filter(|offset| *offset <= raw.len())
        .ok_or_else(|| {
            format!(
                "Truncated NSEC3 next hash: {}",
                record.name.to_ascii_lower()
            )
        })?;
    if !valid_type_bitmaps(&raw[bitmap_offset..]) {
        return Err(format!(
            "Invalid NSEC3 type bitmap: {}",
            record.name.to_ascii_lower()
        ));
    }

    Ok(Nsec3Metadata {
        hash_algorithm: raw[0],
        flags: raw[1],
        iterations: u16::from_be_bytes([raw[2], raw[3]]),
        salt: &raw[5..hash_len_offset],
    })
}

/// Canonical form only: strictly increasing window numbers, block lengths in 1..=32, and a nonzero
/// last octet. If one type set had several encodings, signature validation would disagree.
fn valid_type_bitmaps(raw: &[u8]) -> bool {
    let mut offset = 0;
    let mut previous_window = None;
    while offset < raw.len() {
        if raw.len() - offset < 2 {
            return false;
        }
        let window = raw[offset];
        let len = usize::from(raw[offset + 1]);
        offset += 2;
        if !(1..=32).contains(&len)
            || raw.len() - offset < len
            || previous_window.is_some_and(|previous| window <= previous)
            || raw[offset + len - 1] == 0
        {
            return false;
        }
        previous_window = Some(window);
        offset += len;
    }
    true
}

fn is_sha1_nsec3_owner(label: &[u8]) -> bool {
    onetdns_core::from_base32hex_array::<20>(label).is_some()
}

#[cfg(test)]
mod tests;
