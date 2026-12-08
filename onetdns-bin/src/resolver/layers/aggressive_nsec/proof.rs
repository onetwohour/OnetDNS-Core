//! A denial's RRsets as the layer stores them: grouped with their signatures from a validated
//! response, and read back with the TTL each record has left.

use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_proto::{Name, Record, RecordType};

/// One RRset with the signatures over it, each record with its expiry. Versions of a zone share it.
pub(super) struct Proof {
    pub(super) owner: Name,
    pub(super) rtype: RecordType,
    /// The owner hash of an NSEC3; empty for other types.
    pub(super) hash: Box<[u8]>,
    pub(super) records: Vec<(Record, Instant)>,
    pub(super) signatures: Vec<(Record, Instant)>,
    /// When the last record expires.
    pub(super) expiry: Instant,
}

impl Proof {
    /// None without records, or for an NSEC3 whose owner is not a hash.
    pub(super) fn new(
        records: Vec<(Record, Instant)>,
        signatures: Vec<(Record, Instant)>,
    ) -> Option<Self> {
        let first = &records.first()?.0;
        let hash = if first.rtype == RecordType::NSEC3 {
            onetdns_dnssec::base32hex_decode(first.name.labels().next()?)?.into()
        } else {
            Box::default()
        };
        let expiry = records.iter().map(|(_, expiry)| *expiry).max()?;
        Some(Self {
            owner: first.name.clone(),
            rtype: first.rtype,
            hash,
            records,
            signatures,
            expiry,
        })
    }

    /// Records and signatures, as the store counts them.
    pub(super) fn len(&self) -> usize {
        self.records.len() + self.signatures.len()
    }

    pub(super) fn expired(&self, now: Instant) -> bool {
        self.expiry <= now
    }
}

/// TTLs set to the time left until expiry; expired records are left out.
pub(super) fn aged(
    records: &[(Record, Instant)],
    now: Instant,
) -> impl Iterator<Item = Record> + '_ {
    records
        .iter()
        .filter(move |(_, expiry)| *expiry > now)
        .map(move |(record, expiry)| {
            let mut record = record.clone();
            record.ttl = expiry.saturating_duration_since(now).as_secs() as u32;
            record
        })
}

/// Groups records into RRsets with the signatures over them; None when an RRset has no signature
/// valid now. A signature over an RRset the response does not carry is dropped: kept, it could
/// pair with an older copy it never signed.
pub(super) fn signed_proofs(eligible: Vec<Record>, now: Instant) -> Option<Vec<Arc<Proof>>> {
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
