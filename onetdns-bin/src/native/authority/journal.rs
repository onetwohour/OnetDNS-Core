//! The zone change journal that IXFR answers from.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use onetdns_authority::budget;
use onetdns_core::memory::{queue_entry_bytes, queue_room, Share};
use onetdns_proto::{RData as ApRData, Record as ApRecord, RecordType as ApRt};

use crate::zones::serial_gt;

/// What changed from one zone serial to the next.
struct ZoneDelta {
    from: u32,
    to: u32,
    records: Arc<[ApRecord]>,
    wire_bytes: usize,
}

impl ZoneDelta {
    fn held(&self) -> usize {
        let records: usize = self.records.iter().map(ApRecord::footprint).sum();
        queue_entry_bytes::<Self>() + 2 * size_of::<usize>() + records
    }
}

pub struct ZoneJournal {
    deltas: VecDeque<ZoneDelta>,
    wire_bytes: usize,
    share: Share,
}

impl Default for ZoneJournal {
    fn default() -> Self {
        Self {
            deltas: VecDeque::new(),
            wire_bytes: 0,
            share: budget::share(),
        }
    }
}

impl ZoneJournal {
    /// Journals the change from `old` to `new`, the zone's records before and after, SOA included.
    pub fn record(&mut self, old: &[ApRecord], new: &[ApRecord]) {
        let (Some((old_soa, from)), Some((new_soa, to))) = (soa_of(old), soa_of(new)) else {
            self.clear();
            return;
        };
        let (deleted, added) = changes(old, new);
        if !serial_gt(to, from) {
            // A secondary at this serial may hold either version, so no change leads on from it.
            let same = deleted.is_empty() && added.is_empty() && key(old_soa) == key(new_soa);
            if !same {
                self.clear();
            }
            return;
        }
        if self.deltas.back().is_some_and(|last| last.to != from) {
            self.clear();
        }
        let records: Arc<[ApRecord]> = std::iter::once(old_soa)
            .chain(deleted)
            .chain(std::iter::once(new_soa))
            .chain(added)
            .cloned()
            .collect();
        let delta = ZoneDelta {
            from,
            to,
            wire_bytes: wire_bytes(records.iter()),
            records,
        };
        // IXFR sends the SOA twice around the changes, AXFR once more than the zone has it.
        let limit = wire_bytes(new).saturating_sub(wire_bytes([new_soa]));
        while self.wire_bytes + delta.wire_bytes >= limit || !self.share.resize(0, delta.held()) {
            if !self.drop_oldest() {
                return;
            }
        }
        self.wire_bytes += delta.wire_bytes;
        self.deltas.push_back(delta);
    }

    fn drop_oldest(&mut self) -> bool {
        let Some(delta) = self.deltas.pop_front() else {
            return false;
        };
        self.wire_bytes -= delta.wire_bytes;
        self.share.resize(delta.held(), 0);
        if let Some(room) = queue_room(self.deltas.len(), self.deltas.capacity()) {
            self.deltas.shrink_to(room);
        }
        true
    }

    fn clear(&mut self) {
        while self.drop_oldest() {}
    }

    pub fn ixfr_records(&self, from: u32, soa: ApRecord) -> Option<impl Iterator<Item = ApRecord>> {
        let (_, current) = soa_of(std::slice::from_ref(&soa))?;
        self.deltas.back().filter(|last| last.to == current)?;
        let first = self.deltas.iter().rposition(|delta| delta.from == from)?;
        let changes: Vec<Arc<[ApRecord]>> = self
            .deltas
            .range(first..)
            .map(|delta| delta.records.clone())
            .collect();
        let changes = changes
            .into_iter()
            .flat_map(|records| (0..records.len()).map(move |at| records[at].clone()));
        Some(
            std::iter::once(soa.clone())
                .chain(changes)
                .chain(std::iter::once(soa)),
        )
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
fn changes<'a>(old: &'a [ApRecord], new: &'a [ApRecord]) -> (Vec<&'a ApRecord>, Vec<&'a ApRecord>) {
    fn keyed(records: &[ApRecord]) -> Keyed<'_> {
        records
            .iter()
            .filter(|record| record.rtype != ApRt::SOA)
            .map(|record| (key(record), record))
            .collect()
    }
    fn lacking<'a>(records: &Keyed<'a>, other: &Keyed<'_>) -> Vec<&'a ApRecord> {
        let other: HashSet<&(Vec<u8>, u32)> = other.iter().map(|(id, _)| id).collect();
        records
            .iter()
            .filter(|(id, _)| !other.contains(id))
            .map(|&(_, record)| record)
            .collect()
    }
    let (old, new) = (keyed(old), keyed(new));
    (lacking(&old, &new), lacking(&new, &old))
}

fn wire_bytes<'a>(records: impl IntoIterator<Item = &'a ApRecord>) -> usize {
    let mut writer = onetdns_proto::Writer::new();
    records
        .into_iter()
        .map(|record| {
            writer.clear();
            record.encode(&mut writer);
            writer.buf.len()
        })
        .sum()
}

#[cfg(test)]
#[path = "../../../tests/unit/native/authority/journal.rs"]
mod tests;
