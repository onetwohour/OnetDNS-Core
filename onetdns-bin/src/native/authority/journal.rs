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
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    use onetdns_proto::Name as ApName;

    fn soa_with_serial(soa: &ApRecord, serial: u32) -> ApRecord {
        let mut r = soa.clone();
        if let ApRData::Soa(s) = &mut r.rdata {
            s.serial = serial;
        }
        r
    }

    /// The records of a zone with eight hosts besides `extra`, closing SOA left out.
    fn zone(serial: u32, refresh: u32, exchange: &str, extra: &str) -> Vec<ApRecord> {
        let hosts: String = (1..=8)
            .map(|host| format!("h{host} IN A 192.0.2.{host}\n"))
            .collect();
        let text = format!(
            "$ORIGIN soa.test.\n@ IN SOA ns admin {serial} {refresh} 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n@ IN MX 10 {exchange}\n{hosts}{extra}"
        );
        let mut records = onetdns_authority::parse_zone(&text, "soa.test")
            .unwrap()
            .axfr_records();
        records.pop();
        records
    }

    #[test]
    /// RFC 1995: each change goes out between the SOA it started from and the one it ended at, and
    /// a name that only changed case is no change.
    fn a_change_goes_out_between_the_soa_records_it_had() {
        let old = zone(1, 300, "Mail", "");
        let new = zone(2, 600, "mail", "added IN A 198.51.100.1\n");
        let mut journal = ZoneJournal::default();
        journal.record(&old, &new);
        let ixfr = journal.ixfr_records(1, &new[0]).unwrap();
        assert_eq!(
            (&ixfr[1], &ixfr[2]),
            (&old[0], &new[0]),
            "변경은 그 당시의 SOA 두 개 사이에 놓입니다"
        );
        assert_eq!(
            ixfr.len(),
            5,
            "대소문자만 바뀐 MX 이름은 변경이 아닙니다: {ixfr:?}"
        );
    }

    #[test]
    /// A secondary at a serial that now names another version cannot be led anywhere from it.
    fn a_change_that_keeps_the_serial_drops_the_journal() {
        let mut journal = ZoneJournal::default();
        journal.record(&zone(1, 300, "mail", ""), &zone(2, 300, "mail", ""));
        let soa = &zone(2, 300, "mail", "")[0];
        assert!(
            journal.ixfr_records(1, soa).is_some(),
            "SOA 만 바뀐 변경도 IXFR 로 보낼 수 있습니다"
        );
        journal.record(
            &zone(2, 300, "mail", ""),
            &zone(2, 300, "mail", "late IN A 198.51.100.2\n"),
        );
        assert!(journal.ixfr_records(1, soa).is_none());
    }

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
        journal.record(&old_records, &new_records);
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
            journal.record(&old, &current);
        }
        assert!(
            journal.deltas.len() < ZoneJournal::MAX,
            "작은 zone의 저널이 고정 개수 상한까지 비대해지지 않습니다"
        );
        let oldest = journal.deltas.front().unwrap().from;
        assert!(journal.path_from(oldest, 65).is_some());
    }
}
