use std::collections::HashMap;

use crate::canonical::{self, give_one_ttl};
use crate::{Record, RecordType};

/// OPT keeps the extended rcode and DO in its TTL field; TSIG and TKEY fix it at 0.
fn ttl_field_is_not_a_lifetime(rtype: RecordType) -> bool {
    matches!(rtype.0, 41 | 249 | 250)
}

fn rrset_key(record: &Record) -> (Vec<u8>, u16, u16, u16) {
    (
        record.name.canonical_key(),
        record.rtype.0,
        record.class.0,
        record.covered_type(),
    )
}

fn same_rrset(a: &Record, b: &Record) -> bool {
    a.class == b.class && canonical::same_rrset(a, b)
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
    // An RRset usually arrives as adjacent records, and lowering a run needs no memory.
    let (mut runs, mut from) = (0, 0);
    while let Some(run) = next_run(records, &mut from) {
        give_one_ttl(&mut records[run]);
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
#[path = "../tests/unit/ttl.rs"]
mod tests;
