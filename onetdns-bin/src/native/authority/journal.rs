//! The zone change journal that IXFR answers from.

use std::collections::HashSet;

use onetdns_proto::{RData as ApRData, Record as ApRecord, RecordType as ApRt};

#[derive(Clone)]
/// What changed from one zone serial to the next.
struct ZoneDelta {
    from: u32,
    to: u32,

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
    deltas: std::collections::VecDeque<ZoneDelta>,
}

impl ZoneJournal {
    const MAX: usize = 64;

    pub fn record(&mut self, from: u32, to: u32, old: &[ApRecord], new: &[ApRecord]) {
        let deleted = difference(old, new);
        let added = difference(new, old);
        if deleted.is_empty() && added.is_empty() {
            if from != to {
                self.deltas.clear();
            }
            return;
        }
        let Some(soa) = new.iter().find(|record| record.rtype == ApRt::SOA) else {
            self.deltas.clear();
            return;
        };
        let soa_bytes = journal_records_wire_bytes(std::slice::from_ref(soa));
        let wire_bytes = journal_records_wire_bytes(&deleted)
            .saturating_add(journal_records_wire_bytes(&added))
            .saturating_add(soa_bytes.saturating_mul(2));
        let axfr_bytes = journal_records_wire_bytes(new).saturating_add(soa_bytes);
        if wire_bytes.saturating_add(soa_bytes.saturating_mul(2)) >= axfr_bytes {
            self.deltas.clear();
            return;
        }
        self.deltas.push_back(ZoneDelta {
            from,
            to,
            deleted,
            added,
            wire_bytes,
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
            records.push(soa_with_serial(soa, delta.from));
            records.extend(delta.deleted.iter().cloned());
            records.push(soa_with_serial(soa, delta.to));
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

/// The records of `a` that `b` lacks, SOA aside.
fn difference(a: &[ApRecord], b: &[ApRecord]) -> Vec<ApRecord> {
    let b: HashSet<&ApRecord> = b.iter().collect();
    a.iter()
        .filter(|r| r.rtype != ApRt::SOA && !b.contains(r))
        .cloned()
        .collect()
}

fn journal_records_wire_bytes(records: &[ApRecord]) -> usize {
    let mut writer = onetdns_proto::Writer::new();
    records.iter().fold(0usize, |sum, record| {
        writer.clear();
        record.encode(&mut writer);
        sum.saturating_add(writer.buf.len())
    })
}

fn soa_with_serial(soa: &ApRecord, serial: u32) -> ApRecord {
    let mut r = soa.clone();
    if let ApRData::Soa(s) = &mut r.rdata {
        s.serial = serial;
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use onetdns_proto::Name as ApName;

    #[test]
    fn ixfr_journal_does_not_retain_deltas_larger_than_axfr() {
        let old = onetdns_authority::parse_zone(
            "$ORIGIN budget.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\na IN A 192.0.2.10\nb IN A 192.0.2.11\nc IN A 192.0.2.12\nd IN A 192.0.2.13\n",
            "budget.test",
        )
        .unwrap();
        let new = onetdns_authority::parse_zone(
            "$ORIGIN budget.test.\n@ IN SOA ns admin 2 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nw IN A 198.51.100.10\nx IN A 198.51.100.11\ny IN A 198.51.100.12\nz IN A 198.51.100.13\n",
            "budget.test",
        )
        .unwrap();
        let mut old_records = old.axfr_records();
        let mut new_records = new.axfr_records();
        old_records.pop();
        new_records.pop();

        let mut journal = ZoneJournal::default();
        journal.record(1, 2, &old_records, &new_records);
        assert!(
            journal.deltas.is_empty(),
            "AXFR보다 큰 증분은 메모리에 보존하지 않습니다"
        );
    }

    #[test]
    fn ixfr_journal_retention_is_bounded_by_current_zone_size() {
        let zone = onetdns_authority::parse_zone(
            "$ORIGIN bounded.test.\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nseed IN A 192.0.2.2\n",
            "bounded.test",
        )
        .unwrap();
        let mut current = zone.axfr_records();
        current.pop();
        let mut journal = ZoneJournal::default();
        for serial in 2..=65 {
            let old = current.clone();
            current[0] = soa_with_serial(&current[0], serial);
            current.push(ApRecord::new(
                ApName::from_str(&format!("added-{serial}.bounded.test")).unwrap(),
                60,
                ApRData::A(Ipv4Addr::new(198, 51, 100, serial as u8)),
            ));
            journal.record(serial - 1, serial, &old, &current);
        }
        assert!(
            journal.deltas.len() < ZoneJournal::MAX,
            "작은 zone의 저널이 고정 개수 상한까지 비대해지지 않습니다"
        );
        let oldest = journal.deltas.front().unwrap().from;
        assert!(journal.path_from(oldest, 65).is_some());
    }
}
