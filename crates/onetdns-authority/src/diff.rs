use std::cmp::Ordering;

use onetdns_proto::labels::canonical_order;
use onetdns_proto::rdata::WireRecord;
use onetdns_proto::{RData, RecordType};

use super::layout::StoredRecord;
use super::Zone;

type Keyed<'a> = ((u16, Vec<u8>, u32), WireRecord<'a>);

impl Zone {
    pub fn same_records(&self, other: &Zone, counted: impl Fn(RecordType) -> bool) -> bool {
        self.differing(other).all(|(owner, records)| {
            let [mut here, mut there] = self.keyed_with(other, owner, records);
            here.retain(|(_, record)| counted(record.rtype));
            there.retain(|(_, record)| counted(record.rtype));
            here.iter()
                .map(|(key, _)| key)
                .eq(there.iter().map(|(key, _)| key))
        })
    }

    pub fn changes<'a>(&'a self, new: &'a Zone) -> [Vec<WireRecord<'a>>; 2] {
        let [mut deleted, mut added] = [Vec::new(), Vec::new()];
        for (owner, records) in self.differing(new) {
            let [old, new] = self.keyed_with(new, owner, records).map(|keyed| {
                let mut keyed = keyed.into_iter();
                std::iter::from_fn(move || {
                    keyed.find(|(_, record)| record.rtype != RecordType::SOA)
                })
            });
            let (mut old, mut new) = (old.peekable(), new.peekable());
            loop {
                let order = match (old.peek(), new.peek()) {
                    (Some((old, _)), Some((new, _))) => old.cmp(new),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => break,
                };
                let (gone, come) = (
                    old.next_if(|_| order.is_le()),
                    new.next_if(|_| order.is_ge()),
                );
                if order.is_lt() {
                    deleted.extend(gone.map(|(_, record)| record));
                } else if order.is_gt() {
                    added.extend(come.map(|(_, record)| record));
                }
            }
        }
        [deleted, added]
    }

    fn differing<'a>(
        &'a self,
        other: &'a Zone,
    ) -> impl Iterator<Item = (&'a [u8], [&'a [StoredRecord]; 2])> {
        let (mut here, mut there) = (self.owners().peekable(), other.owners().peekable());
        std::iter::from_fn(move || loop {
            let order = match (here.peek(), there.peek()) {
                (Some((here, _)), Some((there, _))) => canonical_order(here, there),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => return None,
            };
            let left = here.next_if(|_| order.is_le());
            let right = there.next_if(|_| order.is_ge());
            let (owner, _) = left.or(right)?;
            let records = [left, right].map(|held| held.map_or(&[][..], |(_, records)| records));
            if !self.holds_same(records[0], other, records[1]) {
                return Some((owner, records));
            }
        })
    }

    fn holds_same(&self, records: &[StoredRecord], other: &Zone, others: &[StoredRecord]) -> bool {
        records.len() == others.len()
            && records.iter().zip(others).all(|(here, there)| {
                here.rtype() == there.rtype() && here.read(&self.data) == there.read(&other.data)
            })
    }

    fn keyed_with<'a>(
        &'a self,
        other: &'a Zone,
        owner: &'a [u8],
        [here, there]: [&'a [StoredRecord]; 2],
    ) -> [Vec<Keyed<'a>>; 2] {
        [(self, here), (other, there)].map(|(zone, records)| {
            let key = |record| {
                let record = zone.on_wire(owner, record);
                let canonical = match RData::from_uncompressed_wire(record.rtype, record.rdata) {
                    Ok(rdata) => rdata.canonical(),
                    Err(_) => record.rdata.to_vec(),
                };
                ((record.rtype.0, canonical, record.ttl), record)
            };
            let mut keyed: Vec<Keyed> = records.iter().map(key).collect();
            keyed.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            keyed
        })
    }
}

#[cfg(test)]
#[path = "../tests/unit/diff.rs"]
mod tests;
