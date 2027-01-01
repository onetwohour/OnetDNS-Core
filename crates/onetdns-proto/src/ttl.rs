use std::collections::HashMap;

use crate::canonical::{self, give_one_ttl};
use crate::Record;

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

fn rrset_bit(record: &Record) -> u64 {
    const LOWER: u64 = u64::from_ne_bytes([0x20; 8]);
    const ODD: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut start = [0; 8];
    let name = record.name.as_uncompressed_wire().iter();
    start
        .iter_mut()
        .zip(name)
        .for_each(|(to, from)| *to = *from);
    let kind = u64::from(record.rtype.0) << 16 | u64::from(record.covered_type());
    let hash = (u64::from_ne_bytes(start) | LOWER).wrapping_mul(ODD) ^ kind;
    1 << (hash.wrapping_mul(ODD) >> 58)
}

pub fn normalize_ttls(records: &mut [Record]) {
    // An RRset usually arrives as adjacent records, and lowering a run needs no memory.
    let (mut runs, mut seen, mut may_repeat) = (0, 0, false);
    for run in records.chunk_by_mut(same_rrset) {
        let bit = rrset_bit(&run[0]);
        may_repeat |= seen & bit != 0;
        seen |= bit;
        give_one_ttl(run);
        runs += 1;
    }
    if !may_repeat {
        return;
    }
    let mut lowest: HashMap<(Vec<u8>, u16, u16, u16), u32> = HashMap::new();
    for run in records.chunk_by(same_rrset) {
        let ttl = run[0].ttl;
        let lowest = lowest.entry(rrset_key(&run[0])).or_insert(ttl);
        *lowest = ttl.min(*lowest);
    }
    if lowest.len() == runs {
        return;
    }
    for run in records.chunk_by_mut(same_rrset) {
        let ttl = lowest[&rrset_key(&run[0])];
        run.iter_mut().for_each(|record| record.ttl = ttl);
    }
}

#[cfg(test)]
#[path = "../tests/unit/ttl.rs"]
mod tests;
