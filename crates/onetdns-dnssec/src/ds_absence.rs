use std::slice::from_ref;

use onetdns_proto::{Name, Record, RecordType};

use crate::chain::VerificationBudget;
use crate::nsec::{covering, nsec_at, unique_records};
use crate::nsec3::{Nsec3Ref, ValidatedNsec3Set, MAX_NSEC3_ITERATIONS};
use crate::records::Dnskey;
use crate::response::{proof_validates, ZoneKeys};

pub struct DenialEvidence<'a> {
    pub nsec: &'a [Record],
    pub nsec3: &'a [Record],
    pub rrsigs: &'a [Record],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsAbsence {
    InsecureDelegation,
    NotACut,
    Nonexistent,
    Unproven,
}

impl DsAbsence {
    fn of_types(held: impl Fn(u16) -> bool) -> Self {
        if held(RecordType::DS.0) || held(RecordType::SOA.0) {
            Self::Unproven
        } else if held(RecordType::NS.0) {
            Self::InsecureDelegation
        } else {
            Self::NotACut
        }
    }
}

/// RFC 6840: below a cut or a DNAME the parent's records prove nothing.
pub fn classify_ds_absence(
    parent_zone: &Name,
    parent_keys: &[Dnskey],
    evidence: &DenialEvidence<'_>,
    child: &Name,
    now: u32,
) -> DsAbsence {
    let mut budget = VerificationBudget::new();
    let zone = ZoneKeys {
        apex: parent_zone,
        keys: parent_keys,
        now,
        nsec3_max_iterations: MAX_NSEC3_ITERATIONS,
    };
    let mut signed = |proof: &[Record]| proof_validates(proof, evidence.rrsigs, &zone, &mut budget);
    nsec_ds_absence(evidence.nsec, child, &mut signed)
        .or_else(|| nsec3_ds_absence(evidence.nsec3, child, &mut signed))
        .unwrap_or(DsAbsence::Unproven)
}

fn nsec_ds_absence(
    records: &[Record],
    child: &Name,
    signed: &mut impl FnMut(&[Record]) -> bool,
) -> Option<DsAbsence> {
    if let Some((record, nsec)) = nsec_at(records, child) {
        return signed(from_ref(record)).then(|| DsAbsence::of_types(|rtype| nsec.has_type(rtype)));
    }
    let (record, nsec) = covering(records, child)?;
    signed(from_ref(record)).then(|| {
        if nsec.next.ends_with_ignore_case(child) {
            DsAbsence::NotACut
        } else {
            DsAbsence::Nonexistent
        }
    })
}

fn nsec3_ds_absence(
    records: &[Record],
    child: &Name,
    signed: &mut impl FnMut(&[Record]) -> bool,
) -> Option<DsAbsence> {
    let prepared = ValidatedNsec3Set::new(records, child)?;
    let mut hashes = prepared.hashes(child);
    let hash = hashes.ancestor(child.num_labels())?;
    if let Some(record) = prepared.matching(&hash) {
        let nsec3 = Nsec3Ref::from_record(record)?;
        return signed(from_ref(record))
            .then(|| DsAbsence::of_types(|rtype| nsec3.has_type(rtype)));
    }
    let (labels, encloser) = prepared.closest_encloser(&mut hashes)?;
    let (covering, opt_out) = prepared.covering(&hashes.ancestor(labels + 1)?)?;
    signed(&unique_records([encloser, covering])).then_some(if opt_out {
        DsAbsence::InsecureDelegation
    } else {
        DsAbsence::Nonexistent
    })
}

#[cfg(test)]
#[path = "../tests/unit/ds_absence.rs"]
mod tests;
