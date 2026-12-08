//! Checks the records of one response with the validated keys of the zone that holds them: an
//! answer RRset, with the proof a wildcard expansion needs, and a denial with its SOA. The minimal
//! proof is picked before any signature is checked, so unrelated records padding a response cannot
//! force public-key operations.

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
pub enum Denial {
    /// `records` holds the apex SOA, the proof and their signatures. An answer that claims AD keeps
    /// only these in its authority section: an unvalidated NSEC riding along could later be used to
    /// deny names that exist.
    Proven { records: Vec<Record>, opt_out: bool },
    /// `excessive_nsec3` when the only proof offered was NSEC3 with more iterations than allowed.
    Unproven { excessive_nsec3: bool },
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
/// behind the wildcard.
pub fn validate_answer(
    owner: &Name,
    rtype: RecordType,
    answers: &[Record],
    authorities: &[Record],
    zone: &ZoneKeys,
    budget: &mut VerificationBudget,
) -> bool {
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
    if rrset.is_empty() || rrsigs.is_empty() {
        return false;
    }
    validate_rrset_in_zone_with_budget_and(
        &rrset,
        &rrsigs,
        zone.keys,
        zone.apex,
        zone.now,
        budget,
        |signature, budget| {
            let labels = usize::from(signature.labels);
            labels == owner.num_labels()
                || wildcard_expansion_proven(authorities, owner, labels, zone, budget)
        },
    )
    .is_ok()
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
                records: kept_records(&soa, &proof, authorities),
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
                    records: kept_records(&soa, &proof, authorities),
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

fn wildcard_expansion_proven(
    authorities: &[Record],
    qname: &Name,
    closest_encloser_labels: usize,
    zone: &ZoneKeys,
    budget: &mut VerificationBudget,
) -> bool {
    let nsec = records_of(authorities, RecordType::NSEC);
    if nsec_wildcard_expansion_proof(&nsec, qname, closest_encloser_labels)
        .is_some_and(|proof| proof_validates(&proof, authorities, zone, budget))
    {
        return true;
    }
    let nsec3 = records_of(authorities, RecordType::NSEC3);
    nsec3_max_iterations(&nsec3) <= zone.nsec3_max_iterations
        && nsec3_wildcard_expansion_proof(&nsec3, qname, closest_encloser_labels)
            .is_some_and(|proof| proof_validates(&proof, authorities, zone, budget))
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

fn kept_records(soa: &[Record], proof: &[Record], authorities: &[Record]) -> Vec<Record> {
    let checked: Vec<&Record> = soa.iter().chain(proof).collect();
    let signatures = authorities.iter().filter(|record| {
        record.class == DnsClass::IN
            && record.rtype == RecordType::RRSIG
            && Rrsig::from_record(record).is_some_and(|signature| {
                checked.iter().any(|covered| {
                    covered.rtype.0 == signature.type_covered
                        && covered.name.eq_ignore_case(&record.name)
                })
            })
    });
    checked.iter().copied().chain(signatures).cloned().collect()
}

#[cfg(test)]
mod tests;
