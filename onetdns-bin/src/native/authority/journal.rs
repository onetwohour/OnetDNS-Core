//! The zone change journal that IXFR answers from.

use std::collections::{HashSet, VecDeque};

use onetdns_proto::{RData as ApRData, Record as ApRecord, RecordType as ApRt};

#[derive(Clone)]
/// What changed from one zone serial to the next.
struct ZoneDelta {
    from: u32,
    to: u32,

    /// The SOA records at `from` and at `to`, as they were served.
    old_soa: ApRecord,
    new_soa: ApRecord,

    deleted: Vec<ApRecord>,

    added: Vec<ApRecord>,

    /// Encoded size; a delta larger than the full zone is dropped.
    wire_bytes: usize,
}

#[derive(Default)]
/// Recent zone changes, so secondaries can fetch only what changed. Once the changes add up to
/// more than the full zone they are dropped, since a full transfer is then cheaper.
pub struct ZoneJournal {
    /// Oldest first.
    deltas: VecDeque<ZoneDelta>,
}

impl ZoneJournal {
    const MAX: usize = 64;

    /// Journals the change from `old` to `new`, the zone's records before and after, SOA included.
    pub fn record(&mut self, old: &[ApRecord], new: &[ApRecord]) {
        let (Some((old_soa, from)), Some((new_soa, to))) = (soa_of(old), soa_of(new)) else {
            self.deltas.clear();
            return;
        };
        let (deleted, added) = changes(old, new);
        if from == to {
            // A secondary at this serial may hold either version, so no change leads on from it.
            if !deleted.is_empty() || !added.is_empty() || key(old_soa) != key(new_soa) {
                self.deltas.clear();
            }
            return;
        }
        let soa_bytes = wire_bytes([new_soa]);
        let delta_bytes = wire_bytes(&deleted)
            .saturating_add(wire_bytes(&added))
            .saturating_add(wire_bytes([old_soa, new_soa]));
        let axfr_bytes = wire_bytes(new).saturating_add(soa_bytes);
        if delta_bytes.saturating_add(soa_bytes.saturating_mul(2)) >= axfr_bytes {
            self.deltas.clear();
            return;
        }
        self.deltas.push_back(ZoneDelta {
            from,
            to,
            old_soa: old_soa.clone(),
            new_soa: new_soa.clone(),
            deleted,
            added,
            wire_bytes: delta_bytes,
        });
        let mut retained_bytes = self
            .deltas
            .iter()
            .fold(0usize, |sum, delta| sum.saturating_add(delta.wire_bytes));
        while self.deltas.len() > Self::MAX
            || retained_bytes.saturating_add(soa_bytes.saturating_mul(2)) >= axfr_bytes
        {
            let Some(removed) = self.deltas.pop_front() else {
                break;
            };
            retained_bytes = retained_bytes.saturating_sub(removed.wire_bytes);
        }
    }

    /// The IXFR answer for a client behind the zone's current `soa` (RFC 1995): `soa`, then each
    /// change as its old SOA, the deleted records, its new SOA and the added records, then `soa`
    /// again. `None` when the journal no longer reaches back to the client's serial `from`.
    pub fn ixfr_records(&self, from: u32, soa: &ApRecord) -> Option<Vec<ApRecord>> {
        let ApRData::Soa(current) = &soa.rdata else {
            return None;
        };
        let path = self.path_from(from, current.serial)?;
        let mut records = vec![soa.clone()];
        for delta in path {
            records.push(delta.old_soa.clone());
            records.extend(delta.deleted.iter().cloned());
            records.push(delta.new_soa.clone());
            records.extend(delta.added.iter().cloned());
        }
        records.push(soa.clone());
        Some(records)
    }

    /// `None` when the chain from `client_serial` is broken.
    fn path_from(&self, client_serial: u32, current: u32) -> Option<Vec<&ZoneDelta>> {
        if client_serial == current {
            return Some(vec![]);
        }
        let mut path = Vec::new();
        let mut cur = client_serial;
        while cur != current {
            let d = self.deltas.iter().find(|d| d.from == cur)?;
            path.push(d);
            cur = d.to;
            if path.len() > Self::MAX {
                return None;
            }
        }
        Some(path)
    }
}

fn soa_of(records: &[ApRecord]) -> Option<(&ApRecord, u32)> {
    records.iter().find_map(|record| match &record.rdata {
        ApRData::Soa(soa) if record.rtype == ApRt::SOA => Some((record, soa.serial)),
        _ => None,
    })
}

/// A record as the journal compares it: canonical form and TTL, so a name that only changed case
/// is no change.
fn key(record: &ApRecord) -> (Vec<u8>, u32) {
    (record.canonical_key(), record.ttl)
}

type Keyed<'a> = Vec<((Vec<u8>, u32), &'a ApRecord)>;

/// The records `new` deletes from `old` and those it adds, SOA aside.
fn changes(old: &[ApRecord], new: &[ApRecord]) -> (Vec<ApRecord>, Vec<ApRecord>) {
    fn keyed(records: &[ApRecord]) -> Keyed<'_> {
        records
            .iter()
            .filter(|record| record.rtype != ApRt::SOA)
            .map(|record| (key(record), record))
            .collect()
    }
    fn lacking(records: &Keyed<'_>, other: &Keyed<'_>) -> Vec<ApRecord> {
        let other: HashSet<&(Vec<u8>, u32)> = other.iter().map(|(id, _)| id).collect();
        records
            .iter()
            .filter(|(id, _)| !other.contains(id))
            .map(|&(_, record)| record.clone())
            .collect()
    }
    let (old, new) = (keyed(old), keyed(new));
    (lacking(&old, &new), lacking(&new, &old))
}

fn wire_bytes<'a>(records: impl IntoIterator<Item = &'a ApRecord>) -> usize {
    let mut writer = onetdns_proto::Writer::new();
    records.into_iter().fold(0usize, |sum, record| {
        writer.clear();
        record.encode(&mut writer);
        sum.saturating_add(writer.buf.len())
    })
}

#[cfg(test)]
#[path = "../../../tests/unit/native/authority/journal.rs"]
mod tests;
