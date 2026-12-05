//! ZONEMD (RFC 8976): the digest of a whole zone, checked when it is loaded.

use onetdns_proto::{Name, RData, Record};

use crate::canonical::{canonical_name_cmp, canonical_name_into, canonical_rdata};
use crate::records::Rrsig;

pub const ZONEMD_TYPE: u16 = 63;

/// Checks that a transferred zone is complete; RRSIG covers single RRsets, while this catches
/// dropped records.
pub struct Zonemd {
    /// When it differs from the zone's serial there is nothing to compute.
    pub serial: u32,
    /// RFC 8976 defines only SIMPLE (1).
    pub scheme: u8,
    /// SHA-384 (1) or SHA-512 (2).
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
    let zonemds: Vec<&Record> = records
        .iter()
        .filter(|r| r.rtype.0 == ZONEMD_TYPE && r.name.eq_ignore_case(apex))
        .collect();
    if zonemds.is_empty() {
        return ZonemdResult::Absent;
    }
    let mut any_supported = false;
    for z in &zonemds {
        let Some(zmd) = Zonemd::from_record(z) else {
            continue;
        };
        if zmd.scheme != 1 {
            continue;
        }
        let dlen = match zmd.hash_alg {
            1 => 48,
            2 => 64,
            _ => continue,
        };
        if zmd.digest.len() != dlen {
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

/// Excludes the apex ZONEMD and its RRSIG, which would make the digest circular, sorts the rest by
/// name, type and RDATA, and hashes each distinct record once. `None` for an unsupported
/// algorithm.
pub fn compute_zonemd_simple(records: &[Record], apex: &Name, hash_alg: u8) -> Option<Vec<u8>> {
    use sha2::Digest;
    let mut incl: Vec<&Record> = records
        .iter()
        .filter(|r| {
            if r.name.eq_ignore_case(apex) && r.rtype.0 == ZONEMD_TYPE {
                return false;
            }
            if r.name.eq_ignore_case(apex) && r.rtype.0 == 46 {
                if let Some(sig) = Rrsig::from_record(r) {
                    if sig.type_covered == ZONEMD_TYPE {
                        return false;
                    }
                }
            }
            true
        })
        .collect();
    incl.sort_by(|a, b| {
        canonical_name_cmp(&a.name, &b.name)
            .then(a.rtype.0.cmp(&b.rtype.0))
            .then_with(|| canonical_rdata(&a.rdata).cmp(&canonical_rdata(&b.rdata)))
    });

    let mut buf = Vec::new();
    let mut last: Option<(Vec<u8>, u16, u16, Vec<u8>)> = None;
    for r in &incl {
        let crd = canonical_rdata(&r.rdata);
        let mut owner = Vec::new();
        canonical_name_into(&r.name, &mut owner);

        let key = (owner.clone(), r.rtype.0, r.class.0, crd.clone());
        if last.as_ref() == Some(&key) {
            continue;
        }
        buf.extend_from_slice(&owner);
        buf.extend_from_slice(&r.rtype.0.to_be_bytes());
        buf.extend_from_slice(&r.class.0.to_be_bytes());
        buf.extend_from_slice(&r.ttl.to_be_bytes());
        buf.extend_from_slice(&(crd.len() as u16).to_be_bytes());
        buf.extend_from_slice(&crd);
        last = Some(key);
    }
    match hash_alg {
        1 => Some(sha2::Sha384::digest(&buf).to_vec()),
        2 => Some(sha2::Sha512::digest(&buf).to_vec()),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
