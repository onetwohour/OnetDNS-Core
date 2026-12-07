//! Online signing of authoritative zones. Signing builds its input with the same `signed_data`
//! the validator uses, so the two cannot drift apart.

mod denial_chain;
mod proof;
mod reuse;
mod signer;

pub use denial_chain::{DenialMode, Nsec3Params};
pub use proof::{pick_denial_nsec3, pick_denial_nsecs};
pub use signer::{zsk_dnskey_from_pkcs8_pem, SignAlgorithm, ZoneSigner};

use onetdns_proto::{Name, RData, Record, RecordType};

use denial_chain::{build_nsec3_chain, build_nsec_chain, nsec3param_record};
use reuse::ReusableSignatures;

/// How long validators may cache a signed zone's DNSKEY set; a ZSK rollover waits at least this
/// long after publishing a new key.
pub const DNSKEY_TTL: u32 = 3_600;

pub fn sign_zone(records: &[Record], signer: &ZoneSigner, now: u64) -> Vec<Record> {
    sign_zone_with(records, signer, now, &DenialMode::Nsec)
}

/// Removes existing DNSSEC records first, so old and new signatures do not mix. Data below a
/// delegation belongs to the child zone and stays unsigned; at a delegation this server signs only
/// the DS and the denial records.
pub fn sign_zone_with(
    records: &[Record],
    signer: &ZoneSigner,
    now: u64,
    mode: &DenialMode,
) -> Vec<Record> {
    sign_zone_reusing(records, signer, now, mode, &[])
}

/// Re-signing a whole zone for each edit costs time proportional to its size, so an unchanged
/// RRset with enough lifetime left keeps its signature. `previous` must hold only records this
/// server signed and stored itself: an RRSIG from elsewhere would be served unverified. An empty
/// `previous` signs everything.
pub fn sign_zone_reusing(
    records: &[Record],
    signer: &ZoneSigner,
    now: u64,
    mode: &DenialMode,
    previous: &[Record],
) -> Vec<Record> {
    use std::collections::{BTreeMap, HashSet};
    let soa_min = records
        .iter()
        .find_map(|r| match &r.rdata {
            RData::Soa(s) => Some(s.minimum),
            _ => None,
        })
        .unwrap_or(300);

    let mut out: Vec<Record> = records
        .iter()
        .filter(|r| !matches!(r.rtype.0, 46 | 47 | 48 | 50 | 51 | 59 | 60))
        .cloned()
        .collect();
    out.extend(signer.dnskey_records(DNSKEY_TTL));
    out.extend(signer.cds_cdnskey_records(3_600));

    let origin_labels = signer.owner.num_labels();
    let mut delegation_names: Vec<Name> = out
        .iter()
        .filter(|record| {
            record.rtype == RecordType::NS && !record.name.eq_ignore_case(&signer.owner)
        })
        .map(|record| record.name.clone())
        .collect();
    delegation_names.sort_by_key(Name::num_labels);
    let mut delegation_keys = HashSet::<Vec<Vec<u8>>>::new();
    for name in delegation_names {
        let below_existing_cut = ((origin_labels + 1)..name.num_labels())
            .any(|labels| delegation_keys.contains(&canonical_key(&name.suffix(labels))));
        if !below_existing_cut {
            delegation_keys.insert(canonical_key(&name));
        }
    }
    let delegation_scope = |name: &Name| -> u8 {
        if delegation_keys.contains(&canonical_key(name)) {
            return 1;
        }
        for labels in (origin_labels + 1)..name.num_labels() {
            if delegation_keys.contains(&canonical_key(&name.suffix(labels))) {
                return 2;
            }
        }
        0
    };

    let mut owners: BTreeMap<Vec<Vec<u8>>, (Name, Vec<u16>)> = BTreeMap::new();
    for r in &out {
        let scope = delegation_scope(&r.name);
        if scope == 2 || scope == 1 && !matches!(r.rtype, RecordType::NS | RecordType::DS) {
            continue;
        }
        let key = canonical_key(&r.name);
        let e = owners
            .entry(key)
            .or_insert_with(|| (r.name.clone(), Vec::new()));
        if !e.1.contains(&r.rtype.0) {
            e.1.push(r.rtype.0);
        }
    }
    let owner_names: Vec<Name> = owners.values().map(|(name, _)| name.clone()).collect();
    for name in owner_names {
        if name.num_labels() < origin_labels
            || !name.suffix(origin_labels).eq_ignore_case(&signer.owner)
        {
            continue;
        }
        for labels in origin_labels..name.num_labels() {
            let ancestor = name.suffix(labels);
            owners
                .entry(canonical_key(&ancestor))
                .or_insert_with(|| (ancestor, Vec::new()));
        }
    }
    let ordered: Vec<(Name, Vec<u16>)> = owners.into_values().collect();

    match mode {
        DenialMode::Nsec => out.extend(build_nsec_chain(&ordered, soa_min)),
        DenialMode::Nsec3(params) => {
            out.push(nsec3param_record(&signer.owner, params, soa_min));
            out.extend(build_nsec3_chain(&signer.owner, &ordered, params, soa_min));
        }
    }

    let mut sets: BTreeMap<(Vec<Vec<u8>>, u16), Vec<Record>> = BTreeMap::new();
    for r in &out {
        sets.entry((canonical_key(&r.name), r.rtype.0))
            .or_default()
            .push(r.clone());
    }
    let mut signable: Vec<&Vec<Record>> = Vec::new();
    let reusable = ReusableSignatures::new(previous, signer, now);
    for rrset in sets.values() {
        let first = &rrset[0];
        let scope = delegation_scope(&first.name);
        if scope == 2 || scope == 1 && !matches!(first.rtype, RecordType::DS | RecordType::NSEC) {
            continue;
        }
        match reusable.take(rrset) {
            Some(sig) => out.push(sig),
            None => signable.push(rrset),
        }
    }
    sign_rrsets_into(&mut out, &signable, signer, now);
    out
}

/// Below this, starting threads costs more than signing in parallel.
const PARALLEL_SIGN_MIN_RRSETS: usize = 256;

/// RRsets sign independently and the signer is not mutated, so a large zone spreads the work over
/// cores. Chunks are appended in order, so the output does not depend on the core count. A panic in
/// a chunk is re-raised: a half-signed zone would be bogus to validators.
fn sign_rrsets_into(out: &mut Vec<Record>, rrsets: &[&Vec<Record>], signer: &ZoneSigner, now: u64) {
    let sign_part = |part: &[&Vec<Record>]| -> Vec<Record> {
        part.iter()
            .filter_map(|rrset| signer.sign_rrset(rrset, now))
            .collect()
    };

    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .min(rrsets.len().max(1));
    if threads < 2 || rrsets.len() < PARALLEL_SIGN_MIN_RRSETS {
        out.extend(sign_part(rrsets));
        return;
    }

    out.reserve(rrsets.len());
    let chunk = rrsets.len().div_ceil(threads);
    std::thread::scope(|scope| {
        let handles: Vec<_> = rrsets
            .chunks(chunk)
            .map(|part| scope.spawn(move || sign_part(part)))
            .collect();
        for handle in handles {
            match handle.join() {
                Ok(part) => out.extend(part),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
    });
}

/// Labels reversed and lowercased.
fn canonical_key(name: &Name) -> Vec<Vec<u8>> {
    name.labels()
        .iter()
        .rev()
        .map(|l| l.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests;
