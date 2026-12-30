//! Building a zone from records, and the checks that data from every source goes through.

use std::collections::HashSet;
use std::net::Ipv6Addr;
use std::sync::{Arc, OnceLock};

use onetdns_core::memory::Share;
use onetdns_proto::{DnsClass, Name, RData, Record, RecordType};

use super::budget::{pay, Records};
use super::layout::{full_rrset, same_owner, shared, stored, IndexSize, NameIndex, StoredRecord};
use super::store::entry_bytes;
use super::Zone;

fn same_rrset(left: &Record, right: &Record) -> bool {
    left.rtype == right.rtype && same_owner(left, right)
}

fn normalize(records: &mut Vec<Record>, origin: &Name) {
    records.sort_unstable_by(|left, right| {
        left.name
            .canonical_cmp(&right.name)
            .then_with(|| left.rtype.0.cmp(&right.rtype.0))
    });
    // RFC 2181: the TTLs of an RRset are equal, so duplicates show only after this.
    records
        .chunk_by_mut(same_rrset)
        .for_each(onetdns_proto::normalize_ttls);
    let duplicates = drop_duplicate_records(records);
    if duplicates > 0 {
        onetdns_core::info!(
            event = "zone.duplicate_records_dropped",
            zone = %origin.to_ascii_lower(),
            count = duplicates,
            "Kept only one of several identical records"
        );
    }
}

/// RFC 2181: servers suppress duplicates; one kept would break the RRset's signature.
fn drop_duplicate_records(records: &mut Vec<Record>) -> usize {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut repeated = Vec::new();
    let mut at = 0;
    for rrset in records.chunk_by(same_rrset) {
        if rrset.len() > 1 {
            seen.clear();
            for (offset, record) in rrset.iter().enumerate() {
                if !seen.insert(record.rdata.canonical()) {
                    repeated.push(at + offset);
                }
            }
        }
        at += rrset.len();
    }
    let dropped = repeated.len();
    if dropped > 0 {
        let mut repeated = repeated.into_iter().peekable();
        let mut at = 0;
        records.retain(|_| {
            let kept = repeated.next_if_eq(&at).is_none();
            at += 1;
            kept
        });
    }
    dropped
}

fn is_address(record: &Record) -> bool {
    matches!(record.rdata, RData::A(_) | RData::Aaaa(_))
}

fn positions(records: &[Record], rtype: RecordType) -> Arc<[u32]> {
    let others = || {
        records
            .iter()
            .filter(|record| !is_address(record))
            .zip(0..)
            .filter(|(record, _)| record.rtype == rtype)
            .map(|(_, at)| at)
    };
    shared(0, others().count(), others())
}

impl Zone {
    pub(super) fn build(mut records: Records) -> Result<Zone, String> {
        records.shrink_to_fit();
        let Records { mut records, share } = records;
        let mut soas = records
            .iter()
            .filter(|record| record.rtype == RecordType::SOA);
        let origin = match (soas.next(), soas.next()) {
            (Some(soa), None) => soa.name.clone(),
            (None, _) => return Err("The zone has no SOA".into()),
            (_, Some(_)) => return Err("A zone must have exactly one apex SOA".into()),
        };
        let mut storage = [0u8; 255];
        let apex = origin
            .canonical_key_into(&mut storage)
            .ok_or("DNS zone origin exceeds the maximum wire length")?;
        records
            .iter()
            .try_for_each(|record| storable(record, &origin))?;
        normalize(&mut records, &origin);
        let at_apex = records.chunk_by(same_owner).next().unwrap_or_default();
        if full_rrset(at_apex, RecordType::NS).is_empty() {
            return Err("The zone apex has no NS record".into());
        }
        let (soa, soa_ttl) = match full_rrset(at_apex, RecordType::SOA) {
            [Record {
                rdata: RData::Soa(soa),
                ttl,
                ..
            }] => (soa.as_ref().clone(), *ttl),
            _ => return Err("Malformed SOA RDATA".into()),
        };
        let has_delegations = records[at_apex.len()..]
            .iter()
            .any(|record| record.rtype == RecordType::NS);
        check_owners(&records, &origin)?;

        let size = IndexSize::of(&records, apex)?;
        let count = |rtype| {
            records
                .iter()
                .filter(|record| record.rtype == rtype)
                .count()
        };
        let flat = size.flat && count(RecordType::DNAME) == 0;
        let denials = count(RecordType::NSEC) + count(RecordType::NSEC3);
        let addresses = || {
            records.iter().filter_map(|record| match &record.rdata {
                RData::Aaaa(address) => Some(*address),
                _ => None,
            })
        };
        let address_count = addresses().count();
        let others = records.iter().filter(|record| !is_address(record)).count();
        let arenas = entry_bytes(&origin)
            + size.bytes()
            + records.len() * size_of::<StoredRecord>()
            + address_count * size_of::<Ipv6Addr>()
            + denials * size_of::<u32>();
        pay(&share, arenas + others * size_of::<Record>())?;
        let names = NameIndex::build(&records, apex, &size)?;
        check_cname_loops(&records, &names, &share)?;

        let nsec = positions(&records, RecordType::NSEC);
        let nsec3 = positions(&records, RecordType::NSEC3);
        let stored = stored(&records);
        let addresses = shared(Ipv6Addr::UNSPECIFIED, address_count, addresses());
        records.retain(|record| !is_address(record));
        let others: Arc<[Record]> = records.into();
        let kept = others.iter().map(Record::footprint).sum::<usize>();
        share.resize(share.held(), arenas + kept);
        Ok(Zone {
            origin,
            soa,
            soa_ttl,
            names,
            records: stored,
            addresses,
            others,
            has_delegations,
            flat,
            nsec,
            nsec3,
            axfr_wire: Arc::new(OnceLock::new()),
            digest: None,
            home: super::source::ZoneHome::default(),
            share: Arc::new(share),
        })
    }

    pub fn from_transfer(mut records: Records) -> Result<Zone, String> {
        let closing = {
            let mut soas =
                (records.iter().enumerate()).filter(|(_, record)| record.rtype == RecordType::SOA);
            match (soas.next(), soas.next()) {
                (Some((_, first)), Some((at, last))) => {
                    if !same_owner(first, last) || first.rdata.canonical() != last.rdata.canonical()
                    {
                        return Err("The SOA records of the transfer differ".into());
                    }
                    Some(at)
                }
                _ => None,
            }
        };
        if let Some(at) = closing {
            records.records.swap_remove(at);
        }
        Self::build(records)
    }

    pub fn from_records(records: Vec<Record>) -> Result<Zone, String> {
        Self::from_transfer(records.try_into()?)
    }
}

fn storable(record: &Record, origin: &Name) -> Result<(), String> {
    let refused = |why: String| Err(format!("{why}: {}", record.name.to_ascii_lower()));
    if record.class != DnsClass::IN {
        return refused("Records in classes other than IN are not supported".into());
    }
    if !record.rtype.is_data() {
        return refused(format!("TYPE{} is not a data type", record.rtype.0));
    }
    if !record.name.ends_with_ignore_case(origin) {
        return refused("Owner outside the zone".into());
    }
    Ok(())
}

/// Catches violations across the whole zone at load, so the query path never has to handle them:
/// CNAME beside other data leaves the answer undefined, two DNAMEs send one name two ways, and
/// mixed NSEC3 parameters make validators reject denial proofs. Any violation fails the load, so a
/// partly broken zone is never served.
fn check_owners(records: &[Record], origin: &Name) -> Result<(), String> {
    let mut chain: Option<&[u8]> = None;
    let mut dname: Option<&Name> = None;
    for owned in records.chunk_by(same_owner) {
        let name = &owned[0].name;
        let broken = |what: &str| Err(format!("{what}: {}", name.to_ascii_lower()));
        if dname.is_some_and(|above| name.ends_with_ignore_case(above)) {
            return broken("Data exists below a DNAME");
        }
        let cnames = full_rrset(owned, RecordType::CNAME);
        if cnames.len() > 1 {
            return broken("Conflicting CNAME targets");
        }
        let beside_cname = |record: &Record| {
            matches!(
                record.rtype,
                RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
            )
        };
        if !cnames.is_empty() && !owned.iter().all(beside_cname) {
            return broken("CNAME coexists with other data");
        }
        let dnames = full_rrset(owned, RecordType::DNAME);
        if dnames.len() > 1 {
            return broken("Multiple DNAME records");
        }
        if !dnames.is_empty() {
            if !name.eq_ignore_case(origin) && !full_rrset(owned, RecordType::NS).is_empty() {
                return broken("Non-apex DNAME coexists with NS");
            }
            dname = Some(name);
        }
        for record in full_rrset(owned, RecordType::NSEC3) {
            let salt = nsec3_salt(record, origin)?;
            if *chain.get_or_insert(salt) != salt {
                return Err("NSEC3 salts differ within one zone".into());
            }
        }
    }
    Ok(())
}

fn check_cname_loops(records: &[Record], names: &NameIndex, share: &Share) -> Result<(), String> {
    let is_cname = |record: &Record| record.rtype == RecordType::CNAME;
    if !records.iter().any(is_cname) {
        return Ok(());
    }
    let bytes = records.len() * size_of::<u32>();
    pay(share, bytes)?;
    let mut walks = vec![0u32; records.len()];
    for (first, walk) in (0..records.len()).zip(1..) {
        let mut at = first;
        while let RData::Cname(target) = &records[at].rdata {
            if walks[at] == walk {
                return Err(format!("CNAME loop: {}", records[at].name.to_ascii_lower()));
            }
            if walks[at] != 0 {
                break;
            }
            walks[at] = walk;
            match names.records_at(records, target) {
                Some((start, [_, ..])) => at = start,
                _ => break,
            }
        }
    }
    drop(walks);
    share.resize(bytes, 0);
    Ok(())
}

fn nsec3_salt<'a>(record: &'a Record, origin: &Name) -> Result<&'a [u8], String> {
    let refused = |why: &str| Err(format!("{why}: {}", record.name.to_ascii_lower()));
    let RData::Unknown(50, raw) = &record.rdata else {
        return refused("Malformed NSEC3 RDATA");
    };
    let Some((&[algorithm, flags, high, low, salt_len], rest)) = raw.split_first_chunk() else {
        return refused("Truncated NSEC3 RDATA");
    };
    if algorithm != 1 {
        return refused("Unsupported NSEC3 hash algorithm");
    }
    if flags & !1 != 0 {
        return refused("Invalid NSEC3 flags");
    }
    if [high, low] != [0, 0] {
        return refused("NSEC3 iterations must be 0 per RFC 9276");
    }
    let Some((salt, rest)) = rest.split_at_checked(usize::from(salt_len)) else {
        return refused("Truncated NSEC3 salt");
    };
    let [20, rest @ ..] = rest else {
        return refused("NSEC3 SHA-1 next hash length must be 20");
    };
    let Some(bitmap) = rest.get(20..) else {
        return refused("Truncated NSEC3 next hash");
    };
    if !valid_type_bitmaps(bitmap) {
        return refused("Invalid NSEC3 type bitmap");
    }
    let labels = record.name.labels();
    if labels.len() != origin.num_labels() + 1 || !labels.first().is_some_and(is_sha1_nsec3_owner) {
        return refused("Invalid NSEC3 owner name");
    }
    Ok(salt)
}

/// Canonical form only: strictly increasing window numbers, block lengths in 1..=32, and a nonzero
/// last octet. If one type set had several encodings, signature validation would disagree.
fn valid_type_bitmaps(mut raw: &[u8]) -> bool {
    let mut previous = None;
    while let [window, len, rest @ ..] = raw {
        let Some((block, rest)) = rest.split_at_checked(usize::from(*len)) else {
            return false;
        };
        if block.len() > 32
            || block.last().is_none_or(|&last| last == 0)
            || previous >= Some(window)
        {
            return false;
        }
        previous = Some(window);
        raw = rest;
    }
    raw.is_empty()
}

fn is_sha1_nsec3_owner(label: &[u8]) -> bool {
    onetdns_core::from_base32hex_array::<20>(label).is_some()
}

#[cfg(test)]
#[path = "../tests/unit/build.rs"]
mod tests;
