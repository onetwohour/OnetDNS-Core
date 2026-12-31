use std::collections::HashMap;

use super::{RData, Record, RecordType};

/// RFC 2181: a larger TTL counts as 0.
pub const MAX_TTL: u32 = 0x7fff_ffff;

/// OPT keeps the extended rcode and DO in its TTL field; TSIG and TKEY fix it at 0.
fn ttl_field_is_not_a_lifetime(rtype: RecordType) -> bool {
    matches!(rtype.0, 41 | 249 | 250)
}

/// RRSIGs covering different types are different RRsets.
fn covered_type(record: &Record) -> u16 {
    match &record.rdata {
        RData::Unknown(_, raw) if record.rtype == RecordType::RRSIG && raw.len() >= 2 => {
            u16::from_be_bytes([raw[0], raw[1]])
        }
        _ => 0,
    }
}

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

pub fn normalize_ttls(records: &mut [Record]) {
    for record in records.iter_mut() {
        if !ttl_field_is_not_a_lifetime(record.rtype) && record.ttl > MAX_TTL {
            record.ttl = 0;
        }
    }

    // An RRset usually arrives as adjacent records, and lowering a run needs no memory.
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
#[path = "../../tests/unit/rdata/ttl.rs"]
mod tests;
