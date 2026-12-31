use onetdns_proto::{RData, Record};

use super::signer::{ZoneSigner, VALIDITY};
use crate::Dnskey;

pub(super) struct ReusableSignatures<'a> {
    /// One flat key per owner: a vector per label would cost more than signing.
    entries: std::collections::HashMap<(Vec<u8>, u16), (&'a Record, Vec<&'a Record>)>,
}

pub(super) const REUSE_MIN_REMAINING: u64 = VALIDITY / 4;

fn rrsig_reuse_header(record: &Record, apex_wire: &[u8]) -> Option<(u16, u8, u32, u32, u16)> {
    let RData::Unknown(46, raw) = &record.rdata else {
        return None;
    };
    if raw.len() < 18 {
        return None;
    }
    let type_covered = u16::from_be_bytes([raw[0], raw[1]]);
    let algorithm = raw[2];
    let expiration = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let inception = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let key_tag = u16::from_be_bytes([raw[16], raw[17]]);
    let signer = raw.get(18..)?;
    if signer.len() < apex_wire.len()
        || !signer[..apex_wire.len()]
            .iter()
            .zip(apex_wire)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        return None;
    }
    Some((type_covered, algorithm, inception, expiration, key_tag))
}

impl<'a> ReusableSignatures<'a> {
    pub(super) fn new(previous: &'a [Record], signer: &ZoneSigner, now: u64) -> Self {
        let mut entries = std::collections::HashMap::new();
        // A tag two keys share would keep a retired key's signature under the new one.
        let published: Vec<Dnskey> = previous
            .iter()
            .filter(|record| record.rtype.0 == 48 && record.name.eq_ignore_case(&signer.owner))
            .filter_map(Dnskey::from_record)
            .collect();
        let sole_tag = |key: Dnskey| {
            let tag = key.key_tag();
            let mut same = published.iter().filter(|other| other.key_tag() == tag);
            (same.next() == Some(&key) && same.next().is_none()).then_some(tag)
        };
        let zsk_tag = sole_tag(signer.dnskey());
        let ksk_tag = signer.ksk_dnskey().map(sole_tag);
        if zsk_tag.is_none() && ksk_tag.flatten().is_none() {
            return Self { entries };
        }
        let expected_algorithm = signer.algorithm().number();
        let apex_wire = signer.owner.canonical_key();

        let mut rrsets: std::collections::HashMap<(Vec<u8>, u16), Vec<&'a Record>> =
            std::collections::HashMap::new();
        for record in previous.iter().filter(|record| record.rtype.0 != 46) {
            rrsets
                .entry((record.name.canonical_key(), record.rtype.0))
                .or_default()
                .push(record);
        }

        for record in previous.iter().filter(|record| record.rtype.0 == 46) {
            let Some((type_covered, algorithm, inception, expiration, key_tag)) =
                rrsig_reuse_header(record, &apex_wire)
            else {
                continue;
            };
            let expected_tag = if type_covered == 48 {
                ksk_tag.unwrap_or(zsk_tag)
            } else {
                zsk_tag
            };
            let alive = u64::from(expiration) > now.saturating_add(REUSE_MIN_REMAINING)
                && u64::from(inception) <= now;
            if algorithm != expected_algorithm || Some(key_tag) != expected_tag || !alive {
                continue;
            }
            let key = (record.name.canonical_key(), type_covered);
            let Some(rrset) = rrsets.remove(&key) else {
                continue;
            };
            entries.insert(key, (record, rrset));
        }
        Self { entries }
    }

    pub(super) fn take(&self, rrset: &[Record]) -> Option<Record> {
        let first = rrset.first()?;
        let mut buffer = [0u8; 255];
        let key = first.name.canonical_key_into(&mut buffer)?;
        let (sig, previous) = self.entries.get(&(key.to_vec(), first.rtype.0))?;
        rrsets_identical(rrset, previous).then(|| (*sig).clone())
    }
}

fn rrsets_identical(left: &[Record], right: &[&Record]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let same = |a: &Record, b: &Record| {
        a.ttl == b.ttl && a.class == b.class && a.rtype == b.rtype && a.rdata == b.rdata
    };
    let mut used = [false; 8];
    if left.len() > used.len() {
        let key = |record: &Record| (record.ttl, record.class.0, record.rdata.canonical());
        let mut a: Vec<_> = left.iter().map(key).collect();
        let mut b: Vec<_> = right.iter().map(|record| key(record)).collect();
        a.sort();
        b.sort();
        return a == b;
    }
    for candidate in left {
        let mut matched = false;
        for (index, other) in right.iter().enumerate() {
            if !used[index] && same(candidate, other) {
                used[index] = true;
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
    }
    true
}
