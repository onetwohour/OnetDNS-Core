//! The RFC 2181 TTL rules: the ceiling, and one TTL for each RRset.

use std::collections::HashMap;

use super::{RData, Record, RecordType};

/// TTL ceiling from RFC 2181; larger values count as 0.
pub const MAX_TTL: u32 = 0x7fff_ffff;

/// Meta types whose TTL field means something else: OPT carries extended rcode and DO, and TSIG and
/// TKEY fix it at 0.
fn ttl_field_is_not_a_lifetime(rtype: RecordType) -> bool {
    matches!(rtype.0, 41 | 249 | 250)
}

/// RRSIGs covering different types are different RRsets, each sharing the TTL of the RRset it
/// covers, so the type covered, the first 2 bytes, tells them apart.
fn covered_type(record: &Record) -> u16 {
    match &record.rdata {
        RData::Unknown(_, raw) if record.rtype == RecordType::RRSIG && raw.len() >= 2 => {
            u16::from_be_bytes([raw[0], raw[1]])
        }
        _ => 0,
    }
}

/// Key identifying an RRset. The owner name compares case-insensitively.
fn rrset_key(record: &Record) -> (Vec<u8>, u16, u16, u16) {
    let covered = covered_type(record);
    (
        record.name.canonical_key(),
        record.rtype.0,
        record.class.0,
        covered,
    )
}

fn same_rrset(a: &Record, b: &Record) -> bool {
    a.rtype == b.rtype
        && a.class == b.class
        && covered_type(a) == covered_type(b)
        && a.name.eq_ignore_case(&b.name)
}

/// The next run of adjacent records of one RRset from `*from` on, meta records skipped.
fn next_run(records: &[Record], from: &mut usize) -> Option<std::ops::Range<usize>> {
    loop {
        let start = *from;
        let head = records.get(start)?;
        let rest = &records[start + 1..];
        *from = start + 1 + rest.iter().take_while(|r| same_rrset(head, r)).count();
        if !ttl_field_is_not_a_lifetime(head.rtype) {
            return Some(start..*from);
        }
    }
}

/// Applies the RFC 2181 TTL rules to one section. A TTL with the high bit set counts as 0 in full.
/// All TTLs in an RRset must be equal and a server must not send them differing, so each RRset
/// takes its smallest value. Values only go down, so the result never tells a client to keep data
/// longer than the upstream said.
///
/// Different sections are different RRsets; the caller calls this per section.
pub fn normalize_ttls(records: &mut [Record]) {
    for record in records.iter_mut() {
        if !ttl_field_is_not_a_lifetime(record.rtype) && record.ttl > MAX_TTL {
            record.ttl = 0;
        }
    }

    // An RRset usually arrives as adjacent records, and lowering each run of them needs no memory.
    // The runs are grouped by key only when there are several, in case one RRset is split.
    let (mut runs, mut from) = (0, 0);
    while let Some(run) = next_run(records, &mut from) {
        let run = &mut records[run];
        let lowest = run.iter().map(|record| record.ttl).fold(u32::MAX, u32::min);
        run.iter_mut().for_each(|record| record.ttl = lowest);
        runs += 1;
    }
    if runs < 2 {
        return;
    }
    let mut lowest: HashMap<(Vec<u8>, u16, u16, u16), u32> = HashMap::new();
    let mut from = 0;
    while let Some(run) = next_run(records, &mut from) {
        let head = &records[run.start];
        lowest
            .entry(rrset_key(head))
            .and_modify(|ttl| *ttl = (*ttl).min(head.ttl))
            .or_insert(head.ttl);
    }
    if lowest.len() == runs {
        return;
    }
    let mut from = 0;
    while let Some(run) = next_run(records, &mut from) {
        if let Some(&ttl) = lowest.get(&rrset_key(&records[run.start])) {
            records[run].iter_mut().for_each(|record| record.ttl = ttl);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::Name;
    use crate::rdata::DnsClass;
    use std::net::Ipv4Addr;

    fn a(name: &str, ttl: u32, last: u8) -> Record {
        Record::new(
            Name::from_str(name).unwrap(),
            ttl,
            RData::A(Ipv4Addr::new(192, 0, 2, last)),
        )
    }

    #[test]
    fn a_ttl_above_the_ceiling_becomes_zero() {
        let mut records = vec![
            a("x.example.com", 0x8000_0000, 1),
            a("y.example.com", 300, 2),
        ];
        normalize_ttls(&mut records);
        assert_eq!(records[0].ttl, 0);
        assert_eq!(records[1].ttl, 300, "Values below the cap are unchanged");

        let mut edge = vec![a("z.example.com", MAX_TTL, 3)];
        normalize_ttls(&mut edge);
        assert_eq!(edge[0].ttl, MAX_TTL, "The cap itself is a valid value");
    }

    #[test]
    fn one_rrset_leaves_with_one_ttl() {
        let mut records = vec![
            a("host.example.com", 900, 10),
            a("host.example.com", 100, 11),
            a("other.example.com", 700, 12),
        ];
        normalize_ttls(&mut records);
        assert_eq!(records[0].ttl, 100);
        assert_eq!(records[1].ttl, 100);
        assert_eq!(records[2].ttl, 700, "Other names are not grouped");
    }

    #[test]
    /// Case-insensitive, per RFC 4343.
    fn case_does_not_split_an_rrset() {
        let mut records = vec![
            a("Host.Example.COM", 900, 10),
            a("host.example.com", 100, 11),
        ];
        normalize_ttls(&mut records);
        assert_eq!((records[0].ttl, records[1].ttl), (100, 100));
    }

    #[test]
    /// A value zeroed by the ceiling pulls its whole RRset to 0.
    fn the_ceiling_rule_runs_before_the_rrset_rule() {
        let mut records = vec![
            a("host.example.com", 0x8000_0000, 10),
            a("host.example.com", 300, 11),
        ];
        normalize_ttls(&mut records);
        assert_eq!((records[0].ttl, records[1].ttl), (0, 0));
    }

    #[test]
    /// OPT's TTL field holds extended rcode and DO, not a lifetime.
    fn the_opt_pseudo_record_is_left_alone() {
        let flags = 0x8000_0000u32;
        let mut records = vec![Record {
            name: Name::root(),
            rtype: RecordType::OPT,
            class: DnsClass(1232),
            ttl: flags,
            rdata: RData::Unknown(RecordType::OPT.0, Vec::new()),
        }];
        normalize_ttls(&mut records);
        assert_eq!(records[0].ttl, flags);
    }

    #[test]
    fn signatures_over_different_types_are_different_rrsets() {
        let sig = |covered: u16, ttl: u32| {
            let mut raw = covered.to_be_bytes().to_vec();
            raw.extend_from_slice(&[13, 2, 0, 0, 0, 0, 0]);
            Record {
                name: Name::from_str("host.example.com").unwrap(),
                rtype: RecordType::RRSIG,
                class: DnsClass::IN,
                ttl,
                rdata: RData::Unknown(RecordType::RRSIG.0, raw),
            }
        };
        let mut records = vec![sig(1, 900), sig(28, 100), sig(1, 500)];
        normalize_ttls(&mut records);
        assert_eq!(
            records[0].ttl, 500,
            "Only signatures covering A are grouped"
        );
        assert_eq!(
            records[1].ttl, 100,
            "Signatures covering AAAA are unchanged"
        );
        assert_eq!(records[2].ttl, 500);
    }
}
