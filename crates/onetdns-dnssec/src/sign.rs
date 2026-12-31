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

pub fn sign_zone(records: &[Record], signer: &ZoneSigner, now: u64) -> Vec<Record> {
    sign_zone_with(records, signer, now, &DenialMode::Nsec)
}

/// DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM, CDS and CDNSKEY.
pub fn made_by_signing(rtype: RecordType) -> bool {
    matches!(rtype.0, 46 | 47 | 48 | 50 | 51 | 59 | 60)
}

pub fn sign_zone_with(
    records: &[Record],
    signer: &ZoneSigner,
    now: u64,
    mode: &DenialMode,
) -> Vec<Record> {
    sign_zone_reusing(records, signer, now, mode, &[]).records
}

pub struct Signed {
    pub records: Vec<Record>,
    pub new_signatures: usize,
}

/// `previous` must hold only records this server signed: they are reused unverified.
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
    onetdns_proto::normalize_ttls(&mut out);
    zonemd::keep_computed(&mut out, &signer.owner);
    let (soa_ttl, denial_ttl) = soa_ttls(records);
    out.extend(signer.dnskey_records(soa_ttl));
    out.extend(signer.cds_cdnskey_records(soa_ttl));

    let delegations = Delegations::new(&out, &signer.owner);
    let owners = chain_owners(&out, &signer.owner, &delegations);
    match mode {
        DenialMode::Nsec => out.extend(build_nsec_chain(&owners, denial_ttl)),
        DenialMode::Nsec3(params) => {
            out.push(nsec3param_record(&signer.owner, params, denial_ttl));
            out.extend(build_nsec3_chain(
                &signer.owner,
                &owners,
                params,
                denial_ttl,
            ));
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

/// RFC 9077: a denial's TTL is the lower of the SOA's TTL and its MINIMUM.
fn soa_ttls(records: &[Record]) -> (u32, u32) {
    records
        .iter()
        .find_map(|r| match &r.rdata {
            RData::Soa(s) => Some((r.ttl, r.ttl.min(s.minimum))),
            _ => None,
        })
        .unwrap_or((300, 300))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Zone,
    Cut,
    Child,
}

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

    fn chained(&self, record: &Record) -> bool {
        match self.place(&record.name) {
            Place::Zone => true,
            Place::Cut => matches!(record.rtype, RecordType::NS | RecordType::DS),
            Place::Child => false,
        }
    }

    fn signed(&self, record: &Record) -> bool {
        match self.place(&record.name) {
            Place::Zone => true,
            Place::Cut => matches!(record.rtype, RecordType::DS | RecordType::NSEC),
            Place::Child => false,
        }
    }
}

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

/// A panic in a chunk is raised again: a half-signed zone would be bogus.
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

fn canonical_key(name: &Name) -> Vec<Vec<u8>> {
    name.labels()
        .iter()
        .rev()
        .map(|l| l.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
#[path = "../tests/unit/sign.rs"]
mod tests;
