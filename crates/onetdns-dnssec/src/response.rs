//! Checks the records of one response with the validated keys of the zone that holds them: an
//! answer RRset, with the proof a wildcard expansion needs, and a denial with its SOA. The minimal
//! proof is picked before any signature is checked, so unrelated records padding a response cannot
//! force public-key operations.
//!
//! What validated comes back with its signatures, and a response that claims AD keeps only that:
//! the layers above trust such a response whole, so an unvalidated NSEC riding along could later
//! deny names that exist.

use onetdns_proto::{DnsClass, Name, Record, RecordType};

use crate::{
    nsec3_max_iterations, nsec3_name_nonexistent_proof_status, nsec3_nodata_proof,
    nsec3_wildcard_expansion_proof, nsec_name_nonexistent_proof, nsec_nodata_proof,
    nsec_wildcard_expansion_proof, validate_rrset_in_zone_with_budget,
    validate_rrset_in_zone_with_budget_and, Dnskey, Rrsig, VerificationBudget,
};

/// The validated keys of the zone that holds the records.
pub struct ZoneKeys<'a> {
    /// Every signature must name this apex as its signer.
    pub apex: &'a Name,
    pub keys: &'a [Dnskey],
    pub now: u32,
    /// NSEC3 records with more iterations are not examined.
    pub nsec3_max_iterations: u16,
}

#[derive(Debug, PartialEq)]
pub struct ValidAnswer {
    /// The RRset and the signatures over it.
    pub records: Vec<Record>,
    /// For a wildcard expansion, the proof that the next closer name is absent, with its
    /// signatures; empty otherwise.
    pub wildcard_proof: Vec<Record>,
}

#[derive(Debug, PartialEq)]
pub enum Denial {
    /// `records` holds the apex SOA, the proof and their signatures.
    Proven { records: Vec<Record>, opt_out: bool },
    /// `excessive_nsec3` when the only proof offered was NSEC3 with more iterations than allowed.
    Unproven { excessive_nsec3: bool },
}

/// The name whose zone holds the `rtype` RRset at `owner`: the owner itself, except that the DS at
/// a cut belongs to the zone above.
pub fn holding_name(owner: &Name, rtype: RecordType) -> Name {
    match owner.num_labels() {
        labels if rtype == RecordType::DS && labels > 0 => owner.suffix(labels - 1),
        _ => owner.clone(),
    }
}

/// Whether the zone at `apex` holds the `rtype` RRset at `owner`.
pub fn zone_holds(apex: &Name, owner: &Name, rtype: RecordType) -> bool {
    holding_name(owner, rtype).ends_with_ignore_case(apex)
}

/// The signatures over the `covered` RRset at `owner`.
pub fn rrsigs_over(records: &[Record], owner: &Name, covered: RecordType) -> Vec<Rrsig> {
    records
        .iter()
        .filter(|record| {
            record.class == DnsClass::IN
                && record.rtype == RecordType::RRSIG
                && record.name.eq_ignore_case(owner)
        })
        .filter_map(Rrsig::from_record)
        .filter(|rrsig| rrsig.type_covered == covered.0)
        .collect()
}

/// The `rtype` RRset at `owner` in `answers`, checked with its signatures there. Fewer RRSIG labels
/// than the owner has means a wildcard expansion, which must also come with a signed proof in
/// `authorities` that the next closer name is absent; otherwise a more specific name could hide
/// behind the wildcard. None when the RRset does not validate.
pub fn validate_answer(
    owner: &Name,
    rtype: RecordType,
    answers: &[Record],
    authorities: &[Record],
    zone: &ZoneKeys,
    budget: &mut VerificationBudget,
) -> Option<ValidAnswer> {
    let rrset: Vec<Record> = answers
        .iter()
        .filter(|record| {
            record.class == DnsClass::IN
                && record.rtype == rtype
                && record.name.eq_ignore_case(owner)
        })
        .cloned()
        .collect();
    let rrsigs = rrsigs_over(answers, owner, rtype);
    if rrset.is_empty() || rrsigs.is_empty() || !zone_holds(zone.apex, owner, rtype) {
        return None;
    }
    let mut wildcard_proof = Vec::new();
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
            let Some(proof) = wildcard_expansion_proof(authorities, owner, labels, zone, budget)
            else {
                return false;
            };
            wildcard_proof = proof;
            true
        },
    )
    .ok()?;
    Some(ValidAnswer {
        records: kept_records(rrset, answers),
        wildcard_proof,
    })
}

/// Checks the SOA first, as it names the zone the denial came from, then proves the denial with
/// NSEC or NSEC3. `nxdomain` asks for proof that `qname` does not exist; otherwise the proof is that
/// it has no `qtype` records.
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

/// The proof, with its signatures, that no name between the wildcard's encloser and `qname` exists.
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

/// Each record of the picked proof, checked with its own signatures.
fn proof_validates(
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

/// `checked` and the signatures in `section` over each of its RRsets.
fn kept_records(checked: Vec<Record>, section: &[Record]) -> Vec<Record> {
    let signatures: Vec<Record> = section
        .iter()
        .filter(|record| {
            record.class == DnsClass::IN
                && record.rtype == RecordType::RRSIG
                && Rrsig::from_record(record).is_some_and(|signature| {
                    checked.iter().any(|covered| {
                        covered.rtype.0 == signature.type_covered
                            && covered.name.eq_ignore_case(&record.name)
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
mod tests;
