//! Proofs are picked before signatures are checked, so padding cannot force public-key work.

use onetdns_proto::{DnsClass, Name, Record, RecordType};

use crate::{
    nsec3_max_iterations, nsec3_name_nonexistent_proof_status, nsec3_nodata_proof,
    nsec3_wildcard_expansion_proof, nsec_name_nonexistent_proof, nsec_nodata_proof,
    nsec_wildcard_expansion_proof, validate_rrset_in_zone_with_budget,
    validate_rrset_in_zone_with_budget_and, Dnskey, Rrsig, VerificationBudget,
};

pub struct ZoneKeys<'a> {
    pub apex: &'a Name,
    pub keys: &'a [Dnskey],
    pub now: u32,
    pub nsec3_max_iterations: u16,
}

#[derive(Debug, PartialEq)]
pub struct ValidAnswer {
    pub records: Vec<Record>,
    pub wildcard_proof: Vec<Record>,
}

#[derive(Debug, PartialEq)]
pub enum Denial {
    Proven { records: Vec<Record>, opt_out: bool },
    Unproven { excessive_nsec3: bool },
}

/// The DS at a cut belongs to the zone above.
pub fn holding_name(owner: &Name, rtype: RecordType) -> Name {
    match owner.num_labels() {
        labels if rtype == RecordType::DS && labels > 0 => owner.suffix(labels - 1),
        _ => owner.clone(),
    }
}

pub fn zone_holds(apex: &Name, owner: &Name, rtype: RecordType) -> bool {
    holding_name(owner, rtype).ends_with_ignore_case(apex)
}

pub fn rrsigs_over(records: &[Record], owner: &Name, covered: RecordType) -> Vec<Rrsig> {
    records
        .iter()
        .filter(|record| record.rtype == RecordType::RRSIG && is_at(record, owner))
        .filter_map(Rrsig::from_record)
        .filter(|rrsig| covered == RecordType::ANY || rrsig.type_covered == covered.0)
        .collect()
}

pub fn cache_lifetime(
    section: &[Record],
    now: u32,
    uses: impl Fn(&Name, RecordType) -> bool,
) -> Option<u32> {
    section
        .iter()
        .filter(|record| record.class == DnsClass::IN)
        .filter_map(|record| {
            if record.rtype != RecordType::RRSIG {
                return uses(&record.name, record.rtype).then_some(record.ttl);
            }
            let signature = Rrsig::from_record(record)?;
            uses(&record.name, RecordType(signature.type_covered))
                .then(|| record.ttl.min(signature.lifetime(now)))
        })
        .min()
}

/// RFC 8482 lets an ANY answer hold one RRset.
pub fn validate_answer(
    owner: &Name,
    rtype: RecordType,
    answers: &[Record],
    authorities: &[Record],
    zone: &ZoneKeys,
    budget: &mut VerificationBudget,
) -> Option<ValidAnswer> {
    if !zone_holds(zone.apex, owner, rtype) {
        return None;
    }
    let rtype = match rtype {
        RecordType::ANY => {
            answers
                .iter()
                .find(|record| {
                    is_at(record, owner)
                        && record.rtype != RecordType::RRSIG
                        && zone_holds(zone.apex, owner, record.rtype)
                })?
                .rtype
        }
        rtype => rtype,
    };
    let rrset: Vec<Record> = answers
        .iter()
        .filter(|record| record.rtype == rtype && is_at(record, owner))
        .cloned()
        .collect();
    let rrsigs = rrsigs_over(answers, owner, rtype);
    if rrset.is_empty() || rrsigs.is_empty() {
        return None;
    }
    let mut wildcard_proof = None;
    validate_rrset_in_zone_with_budget_and(
        &rrset,
        &rrsigs,
        zone.keys,
        zone.apex,
        zone.now,
        budget,
        |signature, budget| {
            let labels = usize::from(signature.labels);
            if labels == owner.num_labels() {
                return true;
            }
            wildcard_proof = wildcard_expansion_proof(authorities, owner, labels, zone, budget);
            wildcard_proof.is_some()
        },
    )
    .ok()?;
    Some(ValidAnswer {
        records: kept_records(rrset, answers),
        wildcard_proof: wildcard_proof.unwrap_or_default(),
    })
}

fn is_at(record: &Record, owner: &Name) -> bool {
    record.class == DnsClass::IN && record.name.eq_ignore_case(owner)
}

pub fn validate_denial(
    qname: &Name,
    qtype: RecordType,
    nxdomain: bool,
    authorities: &[Record],
    zone: &ZoneKeys,
    budget: &mut VerificationBudget,
) -> Denial {
    if !zone_holds(zone.apex, qname, qtype) {
        return Denial::Unproven {
            excessive_nsec3: false,
        };
    }
    let soa = records_of(authorities, RecordType::SOA)
        .into_iter()
        .filter(|record| record.name.eq_ignore_case(zone.apex))
        .collect::<Vec<_>>();
    if soa.len() != 1
        || validate_rrset_in_zone_with_budget(
            &soa,
            &rrsigs_over(authorities, zone.apex, RecordType::SOA),
            zone.keys,
            zone.apex,
            zone.now,
            budget,
        )
        .is_err()
    {
        return Denial::Unproven {
            excessive_nsec3: false,
        };
    }

    let nsec = records_of(authorities, RecordType::NSEC);
    let nsec_proof = if nxdomain {
        nsec_name_nonexistent_proof(&nsec, qname)
    } else {
        nsec_nodata_proof(&nsec, qname, qtype.0)
    };
    if let Some(proof) = nsec_proof {
        if proof_validates(&proof, authorities, zone, budget) {
            return Denial::Proven {
                records: kept_records([soa.as_slice(), &proof].concat(), authorities),
                opt_out: false,
            };
        }
    }

    let nsec3 = records_of(authorities, RecordType::NSEC3);
    let nsec3_allowed = nsec3_max_iterations(&nsec3) <= zone.nsec3_max_iterations;
    if nsec3_allowed {
        let nsec3_proof = if nxdomain {
            nsec3_name_nonexistent_proof_status(&nsec3, qname)
        } else {
            nsec3_nodata_proof(&nsec3, qname, qtype.0).map(|proof| (proof, false))
        };
        if let Some((proof, opt_out)) = nsec3_proof {
            if proof_validates(&proof, authorities, zone, budget) {
                return Denial::Proven {
                    records: kept_records([soa.as_slice(), &proof].concat(), authorities),
                    opt_out,
                };
            }
        }
    }
    Denial::Unproven {
        excessive_nsec3: !nsec3_allowed && nsec.is_empty() && !nsec3.is_empty(),
    }
}

fn records_of(records: &[Record], rtype: RecordType) -> Vec<Record> {
    records
        .iter()
        .filter(|record| record.class == DnsClass::IN && record.rtype == rtype)
        .cloned()
        .collect()
}

fn wildcard_expansion_proof(
    authorities: &[Record],
    qname: &Name,
    closest_encloser_labels: usize,
    zone: &ZoneKeys,
    budget: &mut VerificationBudget,
) -> Option<Vec<Record>> {
    let nsec = records_of(authorities, RecordType::NSEC);
    let proof = nsec_wildcard_expansion_proof(&nsec, qname, closest_encloser_labels)
        .filter(|proof| proof_validates(proof, authorities, zone, budget))
        .or_else(|| {
            let nsec3 = records_of(authorities, RecordType::NSEC3);
            (nsec3_max_iterations(&nsec3) <= zone.nsec3_max_iterations)
                .then(|| nsec3_wildcard_expansion_proof(&nsec3, qname, closest_encloser_labels))
                .flatten()
                .filter(|proof| proof_validates(proof, authorities, zone, budget))
        })?;
    Some(kept_records(proof, authorities))
}

pub(crate) fn proof_validates(
    proof: &[Record],
    records: &[Record],
    zone: &ZoneKeys,
    budget: &mut VerificationBudget,
) -> bool {
    !proof.is_empty()
        && proof.iter().all(|record| {
            validate_rrset_in_zone_with_budget(
                std::slice::from_ref(record),
                &rrsigs_over(records, &record.name, record.rtype),
                zone.keys,
                zone.apex,
                zone.now,
                budget,
            )
            .is_ok()
        })
}

fn kept_records(checked: Vec<Record>, section: &[Record]) -> Vec<Record> {
    let mut rrsets: Vec<(&Name, u16)> = Vec::new();
    for record in &checked {
        if !rrsets
            .iter()
            .any(|&(name, rtype)| rtype == record.rtype.0 && name.eq_ignore_case(&record.name))
        {
            rrsets.push((&record.name, record.rtype.0));
        }
    }
    let signatures: Vec<Record> = section
        .iter()
        .filter(|record| {
            record.class == DnsClass::IN
                && record.rtype == RecordType::RRSIG
                && Rrsig::from_record(record).is_some_and(|signature| {
                    rrsets.iter().any(|&(name, rtype)| {
                        rtype == signature.type_covered && name.eq_ignore_case(&record.name)
                    })
                })
        })
        .cloned()
        .collect();
    let mut kept = checked;
    kept.extend(signatures);
    kept
}

#[cfg(test)]
#[path = "../tests/unit/response.rs"]
mod tests;
