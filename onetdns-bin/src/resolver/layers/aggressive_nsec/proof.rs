use std::sync::Arc;
use std::time::Duration;

use onetdns_core::Uptime;
use onetdns_proto::{arc_block, heap_block, Name, Record, RecordType};

pub(super) struct Proof {
    pub(super) owner: Name,
    pub(super) rtype: RecordType,
    pub(super) hash: Box<[u8]>,
    pub(super) records: Box<[(Record, Uptime)]>,
    pub(super) signatures: Box<[(Record, Uptime)]>,
    pub(super) expiry: Uptime,
    pub(super) held: usize,
}

impl Proof {
    pub(super) fn new(
        records: Vec<(Record, Uptime)>,
        signatures: Vec<(Record, Uptime)>,
    ) -> Option<Self> {
        let first = &records.first()?.0;
        let hash: Box<[u8]> = if first.rtype == RecordType::NSEC3 {
            onetdns_core::from_base32hex(first.name.labels().next()?)?.into()
        } else {
            Box::default()
        };
        let expiry = records.iter().map(|(_, expiry)| *expiry).max()?;
        let held = arc_block(size_of::<Self>())
            + heap_block(hash.len())
            + held_by(&records)
            + held_by(&signatures);
        Some(Self {
            owner: first.name.clone(),
            rtype: first.rtype,
            hash,
            records: records.into(),
            signatures: signatures.into(),
            expiry,
            held,
        })
    }

    pub(super) fn expired(&self, now: Uptime) -> bool {
        self.expiry <= now
    }
}

fn held_by(records: &[(Record, Uptime)]) -> usize {
    let heaps = records
        .iter()
        .map(|(record, _)| record.name.heap_bytes() + record.rdata.heap_bytes());
    heap_block(size_of_val(records)) + heaps.sum::<usize>()
}

pub(super) fn aged(records: &[(Record, Uptime)], now: Uptime) -> impl Iterator<Item = Record> + '_ {
    records
        .iter()
        .filter(move |(_, expiry)| *expiry > now)
        .map(move |(record, expiry)| {
            let mut record = record.clone();
            record.ttl = expiry.saturating_duration_since(now).as_secs() as u32;
            record
        })
}

/// A signature over an RRset not in the response could pair with an older copy.
pub(super) fn signed_proofs(eligible: Vec<Record>, now: Uptime) -> Option<Vec<Arc<Proof>>> {
    let now_secs = onetdns_core::unix_now() as u32;
    let mut keyed: Vec<(Vec<u8>, u16, bool, Record)> = eligible
        .into_iter()
        .map(|record| {
            let (covered, valid) = if record.rtype == RecordType::RRSIG {
                onetdns_dnssec::Rrsig::from_record(&record).map_or(
                    (record.rtype.0, false),
                    |signature| {
                        let valid = onetdns_dnssec::rrsig_time_valid(&signature, now_secs);
                        (signature.type_covered, valid)
                    },
                )
            } else {
                (record.rtype.0, false)
            };
            (record.name.canonical_key(), covered, valid, record)
        })
        .collect();
    keyed.sort_by(|left, right| (&left.0, left.1).cmp(&(&right.0, right.1)));
    let mut proofs = Vec::new();
    let mut records = Vec::new();
    let mut signatures = Vec::new();
    let mut signed = false;
    let mut keyed = keyed.into_iter().peekable();
    while let Some((owner, covered, valid, record)) = keyed.next() {
        signed |= valid;
        let expiry = now + Duration::from_secs(u64::from(record.ttl));
        if record.rtype == RecordType::RRSIG {
            signatures.push((record, expiry));
        } else {
            records.push((record, expiry));
        }
        if keyed
            .peek()
            .is_none_or(|next| next.0 != owner || next.1 != covered)
        {
            if !records.is_empty() && !signed {
                return None;
            }
            proofs.extend(
                Proof::new(
                    std::mem::take(&mut records),
                    std::mem::take(&mut signatures),
                )
                .map(Arc::new),
            );
            signed = false;
        }
    }
    Some(proofs)
}
