use std::iter::once;

use onetdns_proto::walk::WireRecord;
use onetdns_proto::{Name, Record, RecordType};

use super::layout::{stored_rrset, StoredRecord};
use super::Zone;

impl Zone {
    pub fn all_records(&self) -> impl Iterator<Item = Record> + '_ {
        self.records_except(|_| false)
    }

    pub fn records_except<'a>(
        &'a self,
        skipped: impl Fn(&[u8]) -> bool + 'a,
    ) -> impl Iterator<Item = Record> + 'a {
        self.owners()
            .filter(move |(owner, _)| !skipped(owner))
            .flat_map(|(owner, records)| self.materialized(owner, records))
    }

    pub fn records_at(&self, name: &Name) -> impl Iterator<Item = Record> + '_ {
        let records = self.owner(name).unwrap_or_default();
        self.materialized(name.as_uncompressed_wire(), records)
    }

    pub(super) fn materialized<'a>(
        &'a self,
        owner: &[u8],
        records: &'a [StoredRecord],
    ) -> impl Iterator<Item = Record> + 'a {
        let owner = Name::from_uncompressed_wire(owner);
        records
            .iter()
            .filter_map(move |record| self.at_name(record, owner.as_ref()?))
    }

    pub fn wire_records(&self) -> impl Iterator<Item = WireRecord<'_>> {
        self.owners().flat_map(move |(owner, records)| {
            let read = move |record| self.on_wire(owner, record);
            records.iter().map(read)
        })
    }

    pub fn wire_soa(&self) -> Option<WireRecord<'_>> {
        let soa = stored_rrset(self.owner(&self.origin)?, RecordType::SOA).first()?;
        Some(self.on_wire(self.origin.as_uncompressed_wire(), soa))
    }

    pub fn wire_bytes(&self) -> usize {
        self.wire_records().map(|record| record.wire_bytes()).sum()
    }

    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    pub fn axfr(&self) -> impl Iterator<Item = WireRecord<'_>> {
        let rest = self.wire_records();
        let rest = rest.filter(|record| record.rtype != RecordType::SOA);
        let soa = self.wire_soa();
        soa.into_iter().chain(rest).chain(soa)
    }

    pub fn axfr_records(&self) -> Vec<Record> {
        let soa = self.soa_record();
        let rest = self.all_records();
        let rest = rest.filter(|record| record.rtype != RecordType::SOA);
        once(soa.clone()).chain(rest).chain(once(soa)).collect()
    }

    pub fn records_of_type(&self, rtype: RecordType) -> Vec<Record> {
        self.all_records()
            .filter(|record| record.rtype == rtype)
            .collect()
    }
}

#[cfg(test)]
#[path = "../tests/unit/transfer.rs"]
mod tests;
