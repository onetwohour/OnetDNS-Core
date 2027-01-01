use std::cmp::Ordering;
use std::collections::HashSet;

use crate::{Name, Record, MAX_TTL};

pub fn same_owner(left: &Record, right: &Record) -> bool {
    left.name.eq_ignore_case(&right.name)
}

/// RRSIGs covering different types are different RRsets.
pub fn same_rrset(left: &Record, right: &Record) -> bool {
    left.rtype == right.rtype
        && left.covered_type() == right.covered_type()
        && same_owner(left, right)
}

pub fn order(left: &Record, right: &Record) -> Ordering {
    left.name
        .canonical_cmp(&right.name)
        .then_with(|| left.rtype.0.cmp(&right.rtype.0))
        .then_with(|| left.covered_type().cmp(&right.covered_type()))
}

pub fn same_data(left: &[Record], right: &[Record]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let as_written = |(left, right): (&Record, &Record)| {
        left.ttl == right.ttl && left.class == right.class && left.rdata == right.rdata
    };
    left.iter().zip(right).all(as_written) || {
        let sorted = |rrset: &[Record]| {
            let mut data: Vec<_> = rrset
                .iter()
                .map(|record| (record.ttl, record.class.0, record.rdata.canonical()))
                .collect();
            data.sort_unstable();
            data
        };
        sorted(left) == sorted(right)
    }
}

pub fn push_rrset<'a>(
    out: &mut Vec<u8>,
    owner: &Name,
    ttl: impl Fn(&Record) -> u32,
    rrset: impl Iterator<Item = &'a Record>,
) {
    let mut rdata = Vec::new();
    let mut spans = Vec::with_capacity(rrset.size_hint().0);
    for record in rrset {
        let start = rdata.len();
        record.rdata.push_canonical(&mut rdata);
        spans.push((record, start..rdata.len()));
    }
    spans.sort_unstable_by(|(_, left), (_, right)| rdata[left.clone()].cmp(&rdata[right.clone()]));
    for (record, span) in spans {
        owner.push_canonical_key(out);
        out.extend_from_slice(&record.rtype.0.to_be_bytes());
        out.extend_from_slice(&record.class.0.to_be_bytes());
        out.extend_from_slice(&ttl(record).to_be_bytes());
        out.extend_from_slice(&(span.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata[span]);
    }
}

pub fn canonicalize(records: &mut Vec<Record>) -> usize {
    records.sort_by(order);
    // RFC 2181: the TTLs of an RRset are equal, so duplicates show only after this.
    records.chunk_by_mut(same_rrset).for_each(give_one_ttl);
    drop_duplicates(records)
}

pub(crate) fn give_one_ttl(rrset: &mut [Record]) {
    let lifetime = |record: &Record| Some(record.ttl).filter(|&ttl| ttl <= MAX_TTL);
    let lowest = rrset
        .iter()
        .map(|record| lifetime(record).unwrap_or(0))
        .min();
    for record in rrset {
        record.ttl = lowest.unwrap_or(0);
    }
}

/// RFC 2181: servers suppress duplicates; one kept would break the RRset's signature.
fn drop_duplicates(records: &mut Vec<Record>) -> usize {
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut repeated = Vec::new();
    let mut at = 0;
    for rrset in records.chunk_by(same_rrset) {
        if rrset.len() > 1 {
            seen.clear();
            for (offset, record) in rrset.iter().enumerate() {
                if !seen.insert(record.rdata.canonical()) {
                    repeated.push(at + offset);
                }
            }
        }
        at += rrset.len();
    }
    let dropped = repeated.len();
    if dropped > 0 {
        let mut repeated = repeated.into_iter().peekable();
        let mut at = 0;
        records.retain(|_| {
            let kept = repeated.next_if_eq(&at).is_none();
            at += 1;
            kept
        });
    }
    dropped
}

#[cfg(test)]
#[path = "../tests/unit/canonical.rs"]
mod tests;
