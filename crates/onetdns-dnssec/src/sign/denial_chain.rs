//! The NSEC or NSEC3 chain that proves which names and types a signed zone does not have.

use onetdns_proto::{DnsClass, Name, RData, Record, RecordType};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Nsec3Params {
    /// Each iteration adds validator CPU, so keep it small.
    pub iterations: u16,
    pub salt: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum DenialMode {
    /// Simple, but exposes every name in the zone.
    #[default]
    Nsec,
    /// Hides names behind hashes at a higher validation cost.
    Nsec3(Nsec3Params),
}

/// The last name's next wraps to the first, which covers names past the end. Each NSEC lists NSEC
/// and RRSIG, which exist at its owner; omitting them would prove NODATA for those types.
pub(super) fn build_nsec_chain(ordered: &[(Name, Vec<u16>)], ttl: u32) -> Vec<Record> {
    let n = ordered.len();
    let mut nsecs = Vec::with_capacity(n);
    for i in 0..n {
        let (owner, types) = &ordered[i];
        let (next, _) = &ordered[(i + 1) % n];
        let mut all_types: Vec<u16> = types.clone();
        all_types.push(46);
        all_types.push(47);
        let mut rdata = Vec::new();
        crate::canonical::canonical_name_into(next, &mut rdata);
        rdata.extend_from_slice(&type_bitmap(&all_types));
        nsecs.push(Record {
            name: owner.clone(),
            rtype: RecordType(47),
            class: DnsClass::IN,
            ttl,
            rdata: RData::Unknown(47, rdata),
        });
    }
    nsecs
}

pub(super) fn nsec3param_record(apex: &Name, p: &Nsec3Params, ttl: u32) -> Record {
    let mut rdata = vec![1u8, 0u8];
    rdata.extend_from_slice(&p.iterations.to_be_bytes());
    rdata.push(p.salt.len() as u8);
    rdata.extend_from_slice(&p.salt);
    Record {
        name: apex.clone(),
        rtype: RecordType(51),
        class: DnsClass::IN,
        ttl,
        rdata: RData::Unknown(51, rdata),
    }
}

/// Sorted by hash; colliding hashes merge, since two NSEC3s at one owner are ambiguous. The apex
/// lists NSEC3PARAM.
pub(super) fn build_nsec3_chain(
    apex: &Name,
    ordered: &[(Name, Vec<u16>)],
    p: &Nsec3Params,
    ttl: u32,
) -> Vec<Record> {
    let mut nodes: Vec<(Vec<u8>, Vec<u16>)> = ordered
        .iter()
        .map(|(name, types)| {
            let mut t = types.clone();
            t.push(46);
            if name.eq_ignore_case(apex) {
                t.push(51);
            }
            (crate::nsec3_hash(name, &p.salt, p.iterations), t)
        })
        .collect();
    nodes.sort_by(|a, b| a.0.cmp(&b.0));
    nodes.dedup_by(|a, b| a.0 == b.0);

    let n = nodes.len();
    let mut out = Vec::with_capacity(n);
    let mut skipped = 0usize;
    for i in 0..n {
        let (hash, types) = &nodes[i];
        let (next_hash, _) = &nodes[(i + 1) % n];
        let owner_label = crate::base32hex_encode(hash).to_ascii_lowercase();
        let mut owner_labels = Vec::with_capacity(apex.labels().len() + 1);
        owner_labels.push(owner_label.into_bytes());
        owner_labels.extend(apex.labels().map(<[u8]>::to_vec));

        let owner = match Name::from_labels(owner_labels) {
            Ok(owner) => owner,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let mut rdata = vec![1u8, 0u8];
        rdata.extend_from_slice(&p.iterations.to_be_bytes());
        rdata.push(p.salt.len() as u8);
        rdata.extend_from_slice(&p.salt);
        rdata.push(next_hash.len() as u8);
        rdata.extend_from_slice(next_hash);
        rdata.extend_from_slice(&type_bitmap(types));
        out.push(Record {
            name: owner,
            rtype: RecordType(50),
            class: DnsClass::IN,
            ttl,
            rdata: RData::Unknown(50, rdata),
        });
    }
    if skipped > 0 {
        onetdns_core::error!(event = "dnssec.nsec3_owner_invalid", zone = %apex.to_ascii_lower(), skipped = skipped, nodes = n, "Could not build an NSEC3 owner name, leaving a gap in the chain; denial proofs for this zone will fail validation");
    }
    out
}

/// Canonical form: windows in order, trailing zero octets trimmed, empty windows omitted. The
/// parser accepts only this form.
fn type_bitmap(types: &[u16]) -> Vec<u8> {
    use std::collections::BTreeMap;
    let mut windows: BTreeMap<u8, [u8; 32]> = BTreeMap::new();
    for &t in types {
        let w = (t >> 8) as u8;
        let lo = (t & 0xff) as usize;
        let bm = windows.entry(w).or_insert([0u8; 32]);
        bm[lo / 8] |= 0x80 >> (lo % 8);
    }
    let mut out = Vec::new();
    for (w, bm) in windows {
        let len = bm.iter().rposition(|&b| b != 0).map(|i| i + 1).unwrap_or(0);
        if len == 0 {
            continue;
        }
        out.push(w);
        out.push(len as u8);
        out.extend_from_slice(&bm[..len]);
    }
    out
}
