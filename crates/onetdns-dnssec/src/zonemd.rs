use std::ops::Range;

use onetdns_proto::canonical::{canonicalize, order, push_rrset, same_rrset};
use onetdns_proto::{Name, RData, Record};

pub const ZONEMD_TYPE: u16 = 63;

/// The one scheme RFC 8976 defines.
const SIMPLE: u8 = 1;

const SHA384: u8 = 1;
const SHA512: u8 = 2;

fn digest_len(hash_alg: u8) -> Option<usize> {
    match hash_alg {
        SHA384 => Some(48),
        SHA512 => Some(64),
        _ => None,
    }
}

pub struct Zonemd {
    pub serial: u32,
    pub scheme: u8,
    pub hash_alg: u8,
    pub digest: Vec<u8>,
}

impl Zonemd {
    pub fn from_record(rec: &Record) -> Option<Zonemd> {
        if rec.rtype.0 != ZONEMD_TYPE {
            return None;
        }
        let RData::Unknown(_, raw) = &rec.rdata else {
            return None;
        };
        if raw.len() < 6 {
            return None;
        }
        Some(Zonemd {
            serial: u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
            scheme: raw[4],
            hash_alg: raw[5],
            digest: raw[6..].to_vec(),
        })
    }

    fn rdata(&self) -> RData {
        let mut raw = Vec::with_capacity(6 + self.digest.len());
        raw.extend_from_slice(&self.serial.to_be_bytes());
        raw.extend_from_slice(&[self.scheme, self.hash_alg]);
        raw.extend_from_slice(&self.digest);
        RData::Unknown(ZONEMD_TYPE, raw)
    }
}

pub(crate) fn at_apex(record: &Record, apex: &Name) -> bool {
    record.rtype.0 == ZONEMD_TYPE && record.name.eq_ignore_case(apex)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZonemdResult {
    Verified,

    Absent,

    Mismatch,

    Unsupported,
}

/// RFC 8976 allows several digests; one that matches is enough.
pub fn verify_zonemd(records: &[Record], apex: &Name, soa_serial: u32) -> ZonemdResult {
    let zonemds: Vec<&Record> = records.iter().filter(|r| at_apex(r, apex)).collect();
    if zonemds.is_empty() {
        return ZonemdResult::Absent;
    }
    let mut any_supported = false;
    for z in &zonemds {
        let Some(zmd) = Zonemd::from_record(z) else {
            continue;
        };
        if zmd.scheme != SIMPLE || digest_len(zmd.hash_alg) != Some(zmd.digest.len()) {
            continue;
        }
        any_supported = true;
        if zmd.serial != soa_serial {
            continue;
        }
        if let Some(c) = compute_zonemd_simple(records, apex, zmd.hash_alg) {
            if c == zmd.digest {
                return ZonemdResult::Verified;
            }
        }
    }
    if any_supported {
        ZonemdResult::Mismatch
    } else {
        ZonemdResult::Unsupported
    }
}

fn computed(record: &Record, apex: &Name) -> Option<u8> {
    at_apex(record, apex)
        .then(|| Zonemd::from_record(record))
        .flatten()
        .filter(|zonemd| zonemd.scheme == SIMPLE && digest_len(zonemd.hash_alg).is_some())
        .map(|zonemd| zonemd.hash_alg)
}

pub fn has_zonemd<'r>(records: impl IntoIterator<Item = &'r Record>, apex: &Name) -> bool {
    let mut records = records.into_iter();
    records.any(|record| computed(record, apex).is_some())
}

/// One this server cannot compute is dropped: a validator that can would refuse the zone.
pub fn refresh_zonemd(records: &mut Vec<Record>) {
    canonicalize(records);
    let Some(apex) = soa(records).map(|(apex, _)| apex.clone()) else {
        return;
    };
    keep_computed(records, &apex);
    if let Some(first) = records.iter().position(|record| at_apex(record, &apex)) {
        let held = records[first..]
            .iter()
            .take_while(|record| at_apex(record, &apex));
        let digests = first..first + held.count();
        write_digests(records, digests);
    }
}

pub(crate) fn write_digests(records: &mut [Record], digests: Range<usize>) {
    let Some((apex, serial)) = soa(records).map(|(apex, serial)| (apex.clone(), serial)) else {
        return;
    };
    for at in digests {
        let Some(hash_alg) = computed(&records[at], &apex) else {
            continue;
        };
        if let Some(digest) = compute_zonemd_simple(records, &apex, hash_alg) {
            records[at].rdata = Zonemd {
                serial,
                scheme: SIMPLE,
                hash_alg,
                digest,
            }
            .rdata();
        }
    }
}

fn soa(records: &[Record]) -> Option<(&Name, u32)> {
    records.iter().find_map(|record| match &record.rdata {
        RData::Soa(soa) => Some((&record.name, soa.serial)),
        _ => None,
    })
}

pub(crate) fn keep_computed(records: &mut Vec<Record>, apex: &Name) {
    let mut kept = Vec::new();
    records.retain(|record| {
        if !at_apex(record, apex) {
            return true;
        }
        let hash_alg = computed(record, apex).filter(|hash_alg| !kept.contains(hash_alg));
        kept.extend(hash_alg);
        hash_alg.is_some()
    });
}

pub fn compute_zonemd_simple(records: &[Record], apex: &Name, hash_alg: u8) -> Option<Vec<u8>> {
    match hash_alg {
        SHA384 => Some(digest_simple::<sha2::Sha384>(records, apex)),
        SHA512 => Some(digest_simple::<sha2::Sha512>(records, apex)),
        _ => None,
    }
}

/// RFC 8976 leaves out the apex ZONEMD and its RRSIG.
fn digest_simple<D: sha2::Digest>(records: &[Record], apex: &Name) -> Vec<u8> {
    debug_assert!(records.is_sorted_by(|left, right| order(left, right).is_le()));
    let signs_digest = |record: &Record| {
        let covers = |raw: &[u8]| raw.starts_with(&ZONEMD_TYPE.to_be_bytes());
        matches!(&record.rdata, RData::Unknown(46, raw) if covers(raw))
            && record.name.eq_ignore_case(apex)
    };
    let mut hasher = D::new();
    let mut wire = Vec::new();
    for rrset in records.chunk_by(same_rrset) {
        if at_apex(&rrset[0], apex) {
            continue;
        }
        let covered = rrset.iter().filter(|record| !signs_digest(record));
        wire.clear();
        push_rrset(&mut wire, &rrset[0].name, |record| record.ttl, covered);
        hasher.update(&wire);
    }
    hasher.finalize().to_vec()
}

#[cfg(test)]
#[path = "../tests/unit/zonemd.rs"]
mod tests;
