use std::sync::Arc;

use onetdns_core::memory::Share;
use onetdns_proto::canonical::{canonicalize, same_owner};
use onetdns_proto::{DnsClass, Name, RData, Record, RecordType};

use super::budget::{pay, Records};
use super::denial::Denial;
use super::fields::type_windows;
use super::layout::{
    data_bytes, full_rrset, is_hashed, stored, IndexSize, NameIndex, StoredRecord,
};
use super::store::entry_bytes;
use super::Zone;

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
        let duplicates = canonicalize(&mut records);
        if duplicates > 0 {
            onetdns_core::info!(
                event = "zone.duplicate_records_dropped",
                zone = %origin.to_ascii_lower(),
                count = duplicates,
                "Kept only one of several identical records"
            );
        }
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
        check_owners(&records, &origin)?;

        let size = IndexSize::of(&records, apex)?;
        let data_bytes = data_bytes(&records)?;
        let blocks = entry_bytes(&origin, &soa)
            + size.bytes()
            + records.len() * size_of::<StoredRecord>()
            + data_bytes;
        pay(&share, blocks)?;
        let names = NameIndex::build(&records, apex, &size)?;
        check_cname_loops(&records, &names, &share)?;

        let denial = Denial::of(&records, &names);
        pay(&share, denial.bytes())?;
        let (stored, data) = stored(&records, data_bytes);
        drop(records);
        share.resize(share.held(), blocks + denial.bytes());
        Ok(Zone {
            origin,
            soa,
            soa_ttl,
            names,
            records: stored,
            data,
            denial,
            digest: None,
            home: super::source::ZoneHome::default(),
            _share: Arc::new(share),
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
    let sound = match &record.rdata {
        held @ RData::Unknown(_, raw) => {
            RData::from_uncompressed_wire(record.rtype, raw).is_ok_and(|read| read == *held)
        }
        held => held.record_type() == record.rtype && held.validate().is_ok(),
    };
    if !sound {
        return refused(format!("Malformed {} RDATA", record.rtype.text()));
    }
    Ok(())
}

fn check_owners(records: &[Record], origin: &Name) -> Result<(), String> {
    let mut dname: Option<&Name> = None;
    for owned in records.chunk_by(same_owner) {
        let name = &owned[0].name;
        let broken = |what: &str| Err(format!("{what}: {}", name.to_ascii_lower()));
        if dname.is_some_and(|above| name.ends_with_ignore_case(above)) && !is_hashed(owned) {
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
            check_nsec3(record, origin)?;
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

fn check_nsec3(record: &Record, origin: &Name) -> Result<(), String> {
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
    let Some(rest) = rest.get(usize::from(salt_len)..) else {
        return refused("Truncated NSEC3 salt");
    };
    let [20, rest @ ..] = rest else {
        return refused("NSEC3 SHA-1 next hash length must be 20");
    };
    let Some(bitmap) = rest.get(20..) else {
        return refused("Truncated NSEC3 next hash");
    };
    // A second encoding of one type set would not match its signature.
    if type_windows(bitmap).is_none() {
        return refused("Invalid NSEC3 type bitmap");
    }
    let labels = record.name.labels();
    if labels.len() != origin.num_labels() + 1 || !labels.first().is_some_and(is_sha1_nsec3_owner) {
        return refused("Invalid NSEC3 owner name");
    }
    Ok(())
}

fn is_sha1_nsec3_owner(label: &[u8]) -> bool {
    onetdns_core::from_base32hex_array::<20>(label).is_some()
}

#[cfg(test)]
#[path = "../tests/unit/build.rs"]
mod tests;
