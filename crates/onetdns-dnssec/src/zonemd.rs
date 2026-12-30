//! ZONEMD (RFC 8976): the digest of a whole zone, checked when it is loaded and computed again when
//! this server changes the zone.

use onetdns_proto::{Name, RData, Record, RecordType};

use crate::records::Rrsig;

pub const ZONEMD_TYPE: u16 = 63;

/// The one scheme RFC 8976 defines.
const SIMPLE: u8 = 1;

const SHA384: u8 = 1;
const SHA512: u8 = 2;

/// The digest length of a hash algorithm this server computes.
fn digest_len(hash_alg: u8) -> Option<usize> {
    match hash_alg {
        SHA384 => Some(48),
        SHA512 => Some(64),
        _ => None,
    }
}

/// Checks that a transferred zone is complete; RRSIG covers single RRsets, while this catches
/// dropped records.
pub struct Zonemd {
    /// When it differs from the zone's serial there is nothing to compute.
    pub serial: u32,
    pub scheme: u8,
    pub hash_alg: u8,
    /// Its length must match the algorithm.
    pub digest: Vec<u8>,
}

impl Zonemd {
    /// `None` when the type differs or the 6-byte header is short.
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

/// Whether `record` is a digest of the zone at `apex`.
pub(crate) fn at_apex(record: &Record, apex: &Name) -> bool {
    record.rtype.0 == ZONEMD_TYPE && record.name.eq_ignore_case(apex)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZonemdResult {
    Verified,

    Absent,

    /// A supported ZONEMD exists and none matches; the zone must not be accepted.
    Mismatch,

    /// Every ZONEMD has an unknown scheme, algorithm or length.
    Unsupported,
}

/// Verified when any apex ZONEMD matches; RFC 8976 allows several. Unsupported and Mismatch are
/// kept apart because the first is a lack of means and the second a broken zone. Records whose
/// serial differs from `soa_serial` are skipped.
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

/// The algorithm of a digest of the zone at `apex` that this server computes; `None` for every
/// other record.
fn computed(record: &Record, apex: &Name) -> Option<u8> {
    at_apex(record, apex)
        .then(|| Zonemd::from_record(record))
        .flatten()
        .filter(|zonemd| zonemd.scheme == SIMPLE && digest_len(zonemd.hash_alg).is_some())
        .map(|zonemd| zonemd.hash_alg)
}

/// Whether the zone at `apex` has a digest [`refresh_zonemd`] keeps.
pub fn has_zonemd(records: &[Record], apex: &Name) -> bool {
    records
        .iter()
        .any(|record| computed(record, apex).is_some())
}

/// Makes the digests of a zone match what it holds now, with each RRset under the one TTL it is
/// served with. One this server cannot compute is dropped: a validator that can would refuse the
/// zone.
pub fn refresh_zonemd(records: &mut Vec<Record>) {
    let soa = records.iter().find_map(|record| match &record.rdata {
        RData::Soa(soa) => Some((record.name.clone(), soa.serial)),
        _ => None,
    });
    let Some((apex, serial)) = soa else {
        return;
    };
    keep_computed(records, &apex);
    if !has_zonemd(records, &apex) {
        return;
    }
    onetdns_proto::normalize_ttls(records);
    for hash_alg in [SHA384, SHA512] {
        let held = records
            .iter()
            .position(|record| computed(record, &apex) == Some(hash_alg));
        let Some(position) = held else {
            continue;
        };
        if let Some(digest) = compute_zonemd_simple(records, &apex, hash_alg) {
            records[position].rdata = Zonemd {
                serial,
                scheme: SIMPLE,
                hash_alg,
                digest,
            }
            .rdata();
        }
    }
}

/// Drops the digests of `records` this server cannot compute, and all but one for each algorithm.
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

/// RFC 8976 leaves out the apex ZONEMD and its RRSIG and hashes duplicates once.
fn digest_simple<D: sha2::Digest>(records: &[Record], apex: &Name) -> Vec<u8> {
    let signs_zonemd = |record: &Record| {
        record.rtype == RecordType::RRSIG
            && record.name.eq_ignore_case(apex)
            && Rrsig::from_record(record).is_some_and(|sig| sig.type_covered == ZONEMD_TYPE)
    };
    let mut included: Vec<&Record> = records
        .iter()
        .filter(|record| !at_apex(record, apex) && !signs_zonemd(record))
        .collect();
    included.sort_by(|a, b| {
        a.name
            .canonical_cmp(&b.name)
            .then(a.rtype.0.cmp(&b.rtype.0))
            .then_with(|| a.rdata.canonical().cmp(&b.rdata.canonical()))
    });

    let mut hasher = D::new();
    let (mut last, mut next) = (Vec::new(), Vec::new());
    for record in included {
        let rdata = record.rdata.canonical();
        let mut head = [0; 10];
        head[..2].copy_from_slice(&record.rtype.0.to_be_bytes());
        head[2..4].copy_from_slice(&record.class.0.to_be_bytes());
        head[4..8].copy_from_slice(&record.ttl.to_be_bytes());
        head[8..].copy_from_slice(&(rdata.len() as u16).to_be_bytes());
        next.clear();
        next.extend_from_slice(&record.name.canonical_key());
        let owner = next.len();
        next.extend_from_slice(&head[..4]);
        next.extend_from_slice(&rdata);
        if next != last {
            hasher.update(&next[..owner]);
            hasher.update(head);
            hasher.update(&rdata);
            std::mem::swap(&mut last, &mut next);
        }
    }
    hasher.finalize().to_vec()
}

#[cfg(test)]
#[path = "../tests/unit/zonemd.rs"]
mod tests;
