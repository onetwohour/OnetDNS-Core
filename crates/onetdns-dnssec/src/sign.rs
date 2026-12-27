//! Online signing of authoritative zones. Signing builds its input with the same `signed_data`
//! the validator uses, so the two cannot drift apart.

mod denial_chain;
mod ml_dsa;
#[cfg(any(test, feature = "denial-test-proofs"))]
mod proof;
mod reuse;
mod signer;

pub use denial_chain::{DenialMode, Nsec3Params};
#[cfg(any(test, feature = "denial-test-proofs"))]
pub use proof::{pick_denial_nsec3, pick_denial_nsecs};
pub use signer::{zsk_dnskey_from_pkcs8_pem, SignAlgorithm, ZoneSigner};

use std::collections::{BTreeMap, HashSet};

use onetdns_proto::{Name, RData, Record, RecordType};

use crate::zonemd;
use denial_chain::{build_nsec3_chain, build_nsec_chain, nsec3param_record};
use reuse::ReusableSignatures;

/// How long validators may cache a signed zone's DNSKEY set; a ZSK rollover waits at least this
/// long after publishing a new key.
pub const DNSKEY_TTL: u32 = 3_600;

pub fn sign_zone(records: &[Record], signer: &ZoneSigner, now: u64) -> Vec<Record> {
    sign_zone_with(records, signer, now, &DenialMode::Nsec)
}

/// The types signing drops from its input and makes itself: DNSKEY, RRSIG, NSEC, NSEC3,
/// NSEC3PARAM, CDS and CDNSKEY.
pub fn made_by_signing(rtype: RecordType) -> bool {
    matches!(rtype.0, 46 | 47 | 48 | 50 | 51 | 59 | 60)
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
    sign_zone_reusing(records, signer, now, mode, &[]).records
}

/// A signed zone, with how many of its RRsets needed a new signature rather than keeping one from
/// the previous signing.
pub struct Signed {
    pub records: Vec<Record>,
    pub new_signatures: usize,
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
) -> Signed {
    let mut out: Vec<Record> = records
        .iter()
        .filter(|r| !made_by_signing(r.rtype))
        .cloned()
        .collect();
    // An RRset is served, signed and digested under one TTL.
    onetdns_proto::normalize_ttls(&mut out);
    zonemd::keep_computed(&mut out, &signer.owner);
    out.extend(signer.dnskey_records(DNSKEY_TTL));
    out.extend(signer.cds_cdnskey_records(3_600));

    let delegations = Delegations::new(&out, &signer.owner);
    let owners = chain_owners(&out, &signer.owner, &delegations);
    let ttl = denial_ttl(records);
    match mode {
        DenialMode::Nsec => out.extend(build_nsec_chain(&owners, ttl)),
        DenialMode::Nsec3(params) => {
            out.push(nsec3param_record(&signer.owner, params, ttl));
            out.extend(build_nsec3_chain(&signer.owner, &owners, params, ttl));
        }
    }

    let mut rrsets: BTreeMap<(Vec<Vec<u8>>, u16), Vec<Record>> = BTreeMap::new();
    for record in &out {
        rrsets
            .entry((canonical_key(&record.name), record.rtype.0))
            .or_default()
            .push(record.clone());
    }
    let reusable = ReusableSignatures::new(previous, signer, now);
    let mut unsigned = Vec::new();
    for rrset in rrsets
        .values()
        .filter(|rrset| delegations.signed(&rrset[0]) && !zonemd::at_apex(&rrset[0], &signer.owner))
    {
        match reusable.take(rrset) {
            Some(signature) => out.push(signature),
            None => unsigned.push(rrset),
        }
    }
    let mut new_signatures = unsigned.len();
    sign_rrsets_into(&mut out, &unsigned, signer, now);

    // The zone digest covers every signature but its own.
    zonemd::refresh_zonemd(&mut out);
    let digests: Vec<Record> = out
        .iter()
        .filter(|record| zonemd::at_apex(record, &signer.owner))
        .cloned()
        .collect();
    if !digests.is_empty() {
        out.extend(reusable.take(&digests).or_else(|| {
            new_signatures += 1;
            signer.sign_rrset(&digests, now)
        }));
    }
    Signed {
        records: out,
        new_signatures,
    }
}

/// The TTL of the zone's NSEC, NSEC3 and NSEC3PARAM records: the lower of the SOA's TTL and its
/// MINIMUM (RFC 9077), so a denial is not cached longer than the SOA that comes with it.
fn denial_ttl(records: &[Record]) -> u32 {
    records
        .iter()
        .find_map(|r| match &r.rdata {
            RData::Soa(s) => Some(r.ttl.min(s.minimum)),
            _ => None,
        })
        .unwrap_or(300)
}

/// Where a name stands against the zone's delegations.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Authoritative data of this zone.
    Zone,
    /// A delegation point.
    Cut,
    /// Below a delegation point: the child zone's data, glue included.
    Child,
}

/// The zone's delegation points; an NS set below one is the child's, not another cut.
struct Delegations {
    apex_labels: usize,
    cuts: HashSet<Vec<Vec<u8>>>,
}

impl Delegations {
    fn new(records: &[Record], apex: &Name) -> Self {
        let mut names: Vec<&Name> = records
            .iter()
            .filter(|record| record.rtype == RecordType::NS && !record.name.eq_ignore_case(apex))
            .map(|record| &record.name)
            .collect();
        names.sort_by_key(|name| name.num_labels());
        let mut delegations = Delegations {
            apex_labels: apex.num_labels(),
            cuts: HashSet::new(),
        };
        for name in names {
            if delegations.place(name) != Place::Child {
                delegations.cuts.insert(canonical_key(name));
            }
        }
        delegations
    }

    fn place(&self, name: &Name) -> Place {
        if self.cuts.contains(&canonical_key(name)) {
            return Place::Cut;
        }
        let below = (self.apex_labels + 1..name.num_labels())
            .any(|labels| self.cuts.contains(&canonical_key(&name.suffix(labels))));
        if below {
            Place::Child
        } else {
            Place::Zone
        }
    }

    /// Whether the denial chain lists the record's type at its owner. At a delegation point it
    /// lists NS and DS only.
    fn chained(&self, record: &Record) -> bool {
        match self.place(&record.name) {
            Place::Zone => true,
            Place::Cut => matches!(record.rtype, RecordType::NS | RecordType::DS),
            Place::Child => false,
        }
    }

    /// Whether this zone signs the record's RRset. At a delegation point it signs DS and NSEC only:
    /// the NS set there is the child's.
    fn signed(&self, record: &Record) -> bool {
        match self.place(&record.name) {
            Place::Zone => true,
            Place::Cut => matches!(record.rtype, RecordType::DS | RecordType::NSEC),
            Place::Child => false,
        }
    }
}

/// The names the denial chain covers, in canonical order, with the types each has. Empty
/// non-terminals are among them: they exist, so their NODATA answer needs a record that matches.
fn chain_owners(
    records: &[Record],
    apex: &Name,
    delegations: &Delegations,
) -> Vec<(Name, Vec<u16>)> {
    let mut owners: BTreeMap<Vec<Vec<u8>>, (Name, Vec<u16>)> = BTreeMap::new();
    for record in records.iter().filter(|record| delegations.chained(record)) {
        let (_, types) = owners
            .entry(canonical_key(&record.name))
            .or_insert_with(|| (record.name.clone(), Vec::new()));
        if !types.contains(&record.rtype.0) {
            types.push(record.rtype.0);
        }
    }
    let apex_labels = apex.num_labels();
    let names: Vec<Name> = owners.values().map(|(name, _)| name.clone()).collect();
    for name in names {
        if name.num_labels() < apex_labels || !name.suffix(apex_labels).eq_ignore_case(apex) {
            continue;
        }
        for labels in apex_labels..name.num_labels() {
            let ancestor = name.suffix(labels);
            owners
                .entry(canonical_key(&ancestor))
                .or_insert_with(|| (ancestor, Vec::new()));
        }
    }
    owners.into_values().collect()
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
