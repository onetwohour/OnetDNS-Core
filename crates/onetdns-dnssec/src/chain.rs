//! Validating RRsets and the chain of trust from the root anchor down, under budgets that a
//! hostile zone cannot exhaust.

use std::collections::{HashMap, HashSet};

use onetdns_proto::{Name, Record, RecordType};

use crate::nsec::{nsec_covering_record, unique_records, Nsec};
use crate::nsec3::{Nsec3HashBudget, Nsec3Ref, ValidatedNsec3Set};
use crate::records::{digest, ds_digest_input, Dnskey, Ds, Rrsig};
use crate::response::rrsigs_over;
use crate::verify::{
    accept_expired_now, ds_is_supported, is_post_quantum, rrsig_applies_to_rrset,
    rrsig_time_valid_accepting, signature_algorithm_supported, validate_rrset_shape,
    verify_rrsig_crypto,
};
use crate::DnssecError;

/// One step of the chain of trust: a zone's DNSKEYs and its delegation evidence. Ordered from the
/// root to the leaf.
pub struct ChainLink {
    pub zone: Name,

    /// The raw records, as signature validation needs their canonical form.
    pub dnskeys: Vec<Record>,

    /// Must be signed by a KSK.
    pub dnskey_rrsigs: Vec<Rrsig>,

    /// The DS RRset for the child; empty means the delegation is unsigned.
    pub ds_records: Vec<Record>,
    /// Validated with the parent zone's keys.
    pub ds_rrsigs: Vec<Rrsig>,

    /// NSEC records proving the DS absent, for a secure end of delegation.
    pub ds_nsec_records: Vec<Record>,
    pub ds_nsec3_records: Vec<Record>,
    pub ds_denial_rrsigs: Vec<Record>,

    /// Parsed `ds_records`, the trust basis for the next step.
    pub ds: Vec<Ds>,
}

/// The public-key operations of one response. One starts only while the failed ones outnumber the
/// verified ones by at most one: a key tag can name two keys (RFC 4034), so a signature that
/// verifies may follow one wrong key. Past that the response is bogus, so colliding keys and
/// signatures cannot multiply the work (KeyTrap, CVE-2023-50387).
#[derive(Debug, Default)]
pub struct VerificationBudget {
    verified: usize,
    failed: usize,
}

impl VerificationBudget {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs `verify` if the budget allows another operation, and counts what it returns.
    fn spend(&mut self, verify: impl FnOnce(&mut Self) -> bool) -> Result<bool, DnssecError> {
        if self.failed > self.verified + 1 {
            return Err(DnssecError::BadSignature);
        }
        let verified = verify(self);
        if verified {
            self.verified += 1;
        } else {
            self.failed += 1;
        }
        Ok(verified)
    }
}

/// Does not enforce the signer. Callers that know the apex must use `validate_rrset_in_zone`;
/// this form accepts data signed with any zone's key.
pub fn validate_rrset(
    rrset: &[Record],
    rrsigs: &[Rrsig],
    keys: &[Dnskey],
    now: u32,
) -> Result<(), DnssecError> {
    let mut budget = VerificationBudget::new();
    validate_rrset_for_signer(rrset, rrsigs, keys, now, None, &mut budget, |_, _| true)
}

/// The default form. Without binding the signer, an attacker could sign an RRset with their own
/// zone's key and splice it into another zone's answer.
pub fn validate_rrset_in_zone(
    rrset: &[Record],
    rrsigs: &[Rrsig],
    keys: &[Dnskey],
    zone: &Name,
    now: u32,
) -> Result<(), DnssecError> {
    let mut budget = VerificationBudget::new();
    validate_rrset_in_zone_with_budget(rrset, rrsigs, keys, zone, now, &mut budget)
}

/// Stops at the first zone signature that also satisfies `predicate`, so checks that follow the
/// cryptography, such as wildcard context, share one budget. `predicate` runs only on signatures
/// that verified, and a valid signature it rejects still counts against the budget.
pub fn validate_rrset_in_zone_with(
    rrset: &[Record],
    rrsigs: &[Rrsig],
    keys: &[Dnskey],
    zone: &Name,
    now: u32,
    mut predicate: impl FnMut(&Rrsig) -> bool,
) -> Result<(), DnssecError> {
    let mut budget = VerificationBudget::new();
    validate_rrset_in_zone_with_budget_and(
        rrset,
        rrsigs,
        keys,
        zone,
        now,
        &mut budget,
        |signature, _| predicate(signature),
    )
}

pub fn validate_rrset_in_zone_with_budget(
    rrset: &[Record],
    rrsigs: &[Rrsig],
    keys: &[Dnskey],
    zone: &Name,
    now: u32,
    budget: &mut VerificationBudget,
) -> Result<(), DnssecError> {
    validate_rrset_for_signer(rrset, rrsigs, keys, now, Some(zone), budget, |_, _| true)
}

/// `predicate` must use the same budget when it validates other RRsets.
pub fn validate_rrset_in_zone_with_budget_and(
    rrset: &[Record],
    rrsigs: &[Rrsig],
    keys: &[Dnskey],
    zone: &Name,
    now: u32,
    budget: &mut VerificationBudget,
    predicate: impl FnMut(&Rrsig, &mut VerificationBudget) -> bool,
) -> Result<(), DnssecError> {
    validate_rrset_for_signer(rrset, rrsigs, keys, now, Some(zone), budget, predicate)
}

/// Succeeds on the first signature that verifies. Only combinations that pass the cheap filters
/// (key tag, algorithm, protocol, zone key, revoke) reach a public-key operation, which `budget`
/// bounds. `expected_signer` of `None` does not enforce the signer.
fn validate_rrset_for_signer(
    rrset: &[Record],
    rrsigs: &[Rrsig],
    keys: &[Dnskey],
    now: u32,
    expected_signer: Option<&Name>,
    budget: &mut VerificationBudget,
    mut predicate: impl FnMut(&Rrsig, &mut VerificationBudget) -> bool,
) -> Result<(), DnssecError> {
    let first = validate_rrset_shape(rrset)?;
    // Computed once: each signature is matched against every key.
    let tags: Vec<u16> = keys.iter().map(Dnskey::key_tag).collect();
    for sig in rrsigs {
        if expected_signer.is_some_and(|zone| !sig.signer.eq_ignore_case(zone))
            || !rrsig_applies_to_rrset(sig, first)
            || !signature_algorithm_supported(sig.algorithm)
            || !rrsig_time_valid_accepting(sig, now, accept_expired_now())
        {
            continue;
        }
        for (k, &tag) in keys.iter().zip(&tags) {
            if sig.key_tag != tag
                || sig.algorithm != k.algorithm
                || k.protocol != 3
                || !k.is_zone_key()
                || k.is_revoked()
            {
                continue;
            }
            if budget.spend(|budget| {
                verify_rrsig_crypto(rrset, sig, k).is_ok() && predicate(sig, budget)
            })? {
                return Ok(());
            }
        }
    }
    Err(DnssecError::BadSignature)
}

/// Checks that the DNSKEY records belong to the apex, and trusts the RRset once a key whose digest
/// matches a trusted DS validates its signature: the DS names one KSK, and its signature vouches
/// for the ZSKs. `Invalid` when the records are malformed or no key that signed them matches a DS,
/// `BadSignature` when no such key validates the RRset.
///
/// When a trusted DS names a post-quantum key, only post-quantum keys are candidates or returned,
/// so the zone validates only through post-quantum signatures. Otherwise anyone able to forge the
/// zone's classical signature could break its post-quantum ones and still pass. This is stricter
/// than RFC 6840, which accepts any one valid algorithm.
pub fn validate_dnskey_set(
    dnskeys: &[Record],
    rrsigs: &[Rrsig],
    trusted_ds: &[Ds],
    zone: &Name,
    now: u32,
) -> Result<Vec<Dnskey>, DnssecError> {
    if dnskeys.is_empty()
        || dnskeys
            .iter()
            .any(|record| record.rtype != RecordType::DNSKEY || !record.name.eq_ignore_case(zone))
    {
        return Err(DnssecError::Invalid);
    }
    let keys: Vec<Dnskey> = dnskeys.iter().filter_map(Dnskey::from_record).collect();
    if keys.is_empty() {
        return Err(DnssecError::Invalid);
    }

    let mut trusted_digests = HashMap::<(u16, u8, u8), HashSet<&[u8]>>::new();
    for ds in trusted_ds {
        let expected_len = match ds.digest_type {
            2 => 32,
            4 => 48,
            _ => continue,
        };
        if ds.digest.len() != expected_len {
            continue;
        }
        trusted_digests
            .entry((ds.key_tag, ds.algorithm, ds.digest_type))
            .or_default()
            .insert(&ds.digest);
    }
    let post_quantum = trusted_digests
        .keys()
        .any(|&(_, algorithm, _)| is_post_quantum(algorithm));

    // Each key's tag, and whether a DS vouches for it, hashed when a signature first names it.
    let mut seen: Vec<(u16, Option<bool>)> = keys.iter().map(|key| (key.key_tag(), None)).collect();
    let first = &dnskeys[0];
    let mut budget = VerificationBudget::new();
    let mut vouched = false;
    for sig in rrsigs {
        if !rrsig_time_valid_accepting(sig, now, accept_expired_now())
            || !sig.signer.eq_ignore_case(zone)
            || !rrsig_applies_to_rrset(sig, first)
            || !signature_algorithm_supported(sig.algorithm)
        {
            continue;
        }
        for (key, (tag, ds_match)) in keys.iter().zip(&mut seen) {
            if sig.key_tag != *tag
                || sig.algorithm != key.algorithm
                || key.protocol != 3
                || !key.is_zone_key()
                || key.is_revoked()
                || post_quantum && !is_post_quantum(key.algorithm)
                || !*ds_match.get_or_insert_with(|| {
                    trusted_ds_matches_key(key, *tag, zone, &trusted_digests)
                })
            {
                continue;
            }
            vouched = true;
            if budget.spend(|_| verify_rrsig_crypto(dnskeys, sig, key).is_ok())? {
                return Ok(if post_quantum {
                    keys.into_iter()
                        .filter(|key| is_post_quantum(key.algorithm))
                        .collect()
                } else {
                    keys
                });
            }
        }
    }
    Err(if vouched {
        DnssecError::BadSignature
    } else {
        DnssecError::Invalid
    })
}

/// Hashes once per digest type, however many DS records repeat it.
fn trusted_ds_matches_key(
    key: &Dnskey,
    key_tag: u16,
    zone: &Name,
    trusted_digests: &HashMap<(u16, u8, u8), HashSet<&[u8]>>,
) -> bool {
    let mut input = None;
    [2, 4].into_iter().any(|digest_type| {
        let Some(candidates) = trusted_digests.get(&(key_tag, key.algorithm, digest_type)) else {
            return false;
        };
        let input = input.get_or_insert_with(|| ds_digest_input(key, zone));
        digest(digest_type, input).is_ok_and(|actual| candidates.contains(actual.as_slice()))
    })
}

/// Enforces the leaf zone as the signer, so an answer signed by an intermediate zone's key fails.
pub fn validate_chain(
    root_anchors: &[Ds],
    links: &[ChainLink],
    answer: &[Record],
    answer_rrsigs: &[Rrsig],
    now: u32,
) -> Result<(), DnssecError> {
    let keys = validate_chain_keys(root_anchors, links, now)?;
    let zone = &links.last().ok_or(DnssecError::Invalid)?.zone;
    validate_rrset_in_zone(answer, answer_rrsigs, &keys, zone, now)
}

/// Replaces `trusted_ds` with the child's only after the child DS RRset validates with this zone's
/// keys; replacing it first would trust an unsigned DS. Does not tell insecure delegations apart;
/// use `validate_chain_status` for Secure, Insecure and Bogus.
pub fn validate_chain_keys(
    root_anchors: &[Ds],
    links: &[ChainLink],
    now: u32,
) -> Result<Vec<Dnskey>, DnssecError> {
    let mut trusted_ds = root_anchors.to_vec();
    let mut trusted_keys: Vec<Dnskey> = Vec::new();
    for link in links {
        trusted_keys = validate_dnskey_set(
            &link.dnskeys,
            &link.dnskey_rrsigs,
            &trusted_ds,
            &link.zone,
            now,
        )?;

        if !link.ds_records.is_empty() {
            validate_rrset_in_zone(
                &link.ds_records,
                &link.ds_rrsigs,
                &trusted_keys,
                &link.zone,
                now,
            )?;
            trusted_ds = link.ds.clone();
        }
    }
    Ok(trusted_keys)
}

/// Selecting from untrusted data is safe, since the selection is trusted only after every
/// signature here verifies; this keeps unrelated NSEC and RRSIG records from costing public-key
/// operations. Each record is checked with the signatures at its owner (RFC 4035).
fn denial_proof_valid(
    proof: &[Record],
    rrsigs: &[Record],
    keys: &[Dnskey],
    expected_signer: &Name,
    rtype: RecordType,
    now: u32,
    budget: &mut VerificationBudget,
) -> bool {
    !proof.is_empty()
        && proof.iter().all(|record| {
            record.rtype == rtype
                && validate_rrset_in_zone_with_budget(
                    std::slice::from_ref(record),
                    &rrsigs_over(rrsigs, &record.name, rtype),
                    keys,
                    expected_signer,
                    now,
                    budget,
                )
                .is_ok()
        })
}

/// Only a proof of an unsigned delegation counts; a proof that the name exists, or that it is not
/// a cut, is not DS absence. False means the end of delegation cannot be trusted: Bogus, not
/// Insecure.
fn ds_absence_proven(
    link: &ChainLink,
    child_zone: &Name,
    parent_keys: &[Dnskey],
    now: u32,
) -> bool {
    classify_ds_absence(
        &link.zone,
        parent_keys,
        &DenialEvidence {
            nsec: &link.ds_nsec_records,
            nsec3: &link.ds_nsec3_records,
            rrsigs: &link.ds_denial_rrsigs,
        },
        child_zone,
        now,
    ) == DsAbsence::InsecureDelegation
}

/// Signatures not yet checked.
pub struct DenialEvidence<'a> {
    pub nsec: &'a [Record],
    pub nsec3: &'a [Record],
    /// RRSIG records, matched to each record by owner and covered type.
    pub rrsigs: &'a [Record],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsAbsence {
    /// Nothing below needs validation.
    InsecureDelegation,
    /// The name is inside the parent zone and must be signed with the parent's keys.
    NotACut,
    /// The name does not exist, so neither it nor any name below it is a cut.
    Nonexistent,
    Unproven,
}

/// Reads the type bitmap of the NSEC or NSEC3 matching `child`, which may lie several labels below
/// `parent_zone` (RFC 4035, RFC 5155). NS without DS or SOA is an unsigned delegation; no NS is an
/// ordinary name in the parent zone. A name only covered by an interval has no RRsets, so it cannot
/// be a cut, and unless the interval ends below it, as at an empty non-terminal, no name below it
/// exists either. Below a cut or a DNAME the parent's records prove nothing (RFC 6840). An NSEC3
/// opt-out interval may hide an unsigned delegation, so it counts as one. Deciding from the DS bit
/// alone would let an answer stripped of its signatures pass as an unsigned delegation.
#[expect(clippy::too_many_lines)]
pub fn classify_ds_absence(
    parent_zone: &Name,
    parent_keys: &[Dnskey],
    evidence: &DenialEvidence<'_>,
    child: &Name,
    now: u32,
) -> DsAbsence {
    let mut budget = VerificationBudget::new();
    let bitmap = |ns: bool, ds: bool, soa: bool| {
        if ds || soa {
            DsAbsence::Unproven
        } else if ns {
            DsAbsence::InsecureDelegation
        } else {
            DsAbsence::NotACut
        }
    };

    let exact = evidence
        .nsec
        .iter()
        .find(|record| record.rtype == RecordType::NSEC && record.name.eq_ignore_case(child));
    if let Some(record) = exact {
        if let Some(nsec) = Nsec::from_record(record) {
            if denial_proof_valid(
                std::slice::from_ref(record),
                evidence.rrsigs,
                parent_keys,
                parent_zone,
                RecordType::NSEC,
                now,
                &mut budget,
            ) {
                return bitmap(
                    nsec.has_type(RecordType::NS.0),
                    nsec.has_type(RecordType::DS.0),
                    nsec.has_type(RecordType::SOA.0),
                );
            }
        }
    } else if let Some(record) = nsec_covering_record(evidence.nsec, child) {
        if denial_proof_valid(
            std::slice::from_ref(record),
            evidence.rrsigs,
            parent_keys,
            parent_zone,
            RecordType::NSEC,
            now,
            &mut budget,
        ) {
            let names_below = Nsec::from_record(record).is_some_and(|nsec| {
                nsec.next.num_labels() > child.num_labels()
                    && nsec.next.ends_with_ignore_case(child)
            });
            return if names_below {
                DsAbsence::NotACut
            } else {
                DsAbsence::Nonexistent
            };
        }
    }

    let Some(prepared) = ValidatedNsec3Set::new(evidence.nsec3, child) else {
        return DsAbsence::Unproven;
    };
    let mut hashes = Nsec3HashBudget::default();
    if let Some(record) = prepared.matching_record(child, &mut hashes) {
        let Some(parsed) = Nsec3Ref::from_record(record) else {
            return DsAbsence::Unproven;
        };
        if denial_proof_valid(
            std::slice::from_ref(record),
            evidence.rrsigs,
            parent_keys,
            parent_zone,
            RecordType::NSEC3,
            now,
            &mut budget,
        ) {
            return bitmap(
                parsed.has_type(RecordType::NS.0),
                parsed.has_type(RecordType::DS.0),
                parsed.has_type(RecordType::SOA.0),
            );
        }
        return DsAbsence::Unproven;
    }
    let Some((encloser, encloser_record)) = prepared.closest_encloser_record(child, &mut hashes)
    else {
        return DsAbsence::Unproven;
    };
    let next_closer = child.suffix(encloser.num_labels() + 1);
    let Some((covering, opt_out)) =
        prepared.covering_record_with_opt_out_status(&next_closer, &mut hashes)
    else {
        return DsAbsence::Unproven;
    };
    if !denial_proof_valid(
        &unique_records([encloser_record, covering]),
        evidence.rrsigs,
        parent_keys,
        parent_zone,
        RecordType::NSEC3,
        now,
        &mut budget,
    ) {
        return DsAbsence::Unproven;
    }
    if opt_out {
        DsAbsence::InsecureDelegation
    } else {
        DsAbsence::Nonexistent
    }
}

/// Insecure and Bogus must stay apart: an insecure zone is answered, a bogus one gets SERVFAIL.
pub enum ChainStatus {
    /// With the leaf zone's trusted keys.
    Secure(Vec<Dnskey>),
    Insecure,
    Bogus,
}

pub fn validate_chain_status(root_anchors: &[Ds], links: &[ChainLink], now: u32) -> ChainStatus {
    validate_chain_status_with_options(root_anchors, links, now, false)
}

/// Without a DS absence proof, a missing DS drops to Insecure; an attacker who strips the DS can
/// then disable validation. `validate_chain_status_with_options` can require the proof.
pub fn validate_chain_status_with_options(
    root_anchors: &[Ds],
    links: &[ChainLink],
    now: u32,
    require_ds_absence_proof: bool,
) -> ChainStatus {
    chain_status_from(
        ChainStart::Anchors(root_anchors),
        links,
        now,
        require_ds_absence_proof,
    )
}

/// For a chain whose first zone's keys were validated earlier: `start_keys` are those keys, and the
/// first link's DNSKEY set is not checked again.
pub fn validate_chain_status_from_keys(
    start_keys: &[Dnskey],
    links: &[ChainLink],
    now: u32,
    require_ds_absence_proof: bool,
) -> ChainStatus {
    chain_status_from(
        ChainStart::Keys(start_keys),
        links,
        now,
        require_ds_absence_proof,
    )
}

#[derive(Clone, Copy)]
enum ChainStart<'a> {
    Anchors(&'a [Ds]),
    Keys(&'a [Dnskey]),
}

fn chain_status_from(
    start: ChainStart<'_>,
    links: &[ChainLink],
    now: u32,
    require_ds_absence_proof: bool,
) -> ChainStatus {
    let mut trusted_ds = match start {
        ChainStart::Anchors(anchors) => anchors.to_vec(),
        ChainStart::Keys(_) => Vec::new(),
    };
    let mut keys: Vec<Dnskey> = Vec::new();
    for (i, link) in links.iter().enumerate() {
        keys = match start {
            ChainStart::Keys(start_keys) if i == 0 => start_keys.to_vec(),
            _ => match validate_dnskey_set(
                &link.dnskeys,
                &link.dnskey_rrsigs,
                &trusted_ds,
                &link.zone,
                now,
            ) {
                Ok(k) => k,
                Err(_) => return ChainStatus::Bogus,
            },
        };
        if link.ds_records.is_empty() {
            if i + 1 < links.len() {
                if require_ds_absence_proof {
                    let child_zone = &links[i + 1].zone;
                    if !ds_absence_proven(link, child_zone, &keys, now) {
                        return ChainStatus::Bogus;
                    }
                }
                return ChainStatus::Insecure;
            }
        } else {
            if validate_rrset_in_zone(&link.ds_records, &link.ds_rrsigs, &keys, &link.zone, now)
                .is_err()
            {
                return ChainStatus::Bogus;
            }
            let supported_ds: Vec<Ds> = link
                .ds
                .iter()
                .filter(|ds| ds_is_supported(ds))
                .cloned()
                .collect();
            if supported_ds.is_empty() && i + 1 < links.len() {
                return ChainStatus::Insecure;
            }
            trusted_ds = supported_ds;
        }
    }
    ChainStatus::Secure(keys)
}

/// A missing DS with steps left below is the end of delegation; so is a DS set with no algorithm
/// or digest this server supports, since that is a lack of means, not a forgery. With
/// `require_ds_absence_proof` the absence must be proven by signed NSEC or NSEC3, or it is Bogus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKeySentinel {
    IsTa(u16),
    NotTa(u16),
}

impl RootKeySentinel {
    /// RFC 8509: root-key-sentinel-is-ta- or root-key-sentinel-not-ta- followed by a five-digit
    /// zero-padded key tag.
    pub fn parse(label: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(label).ok()?.to_ascii_lowercase();
        let (tag, is_ta) = if let Some(rest) = text.strip_prefix("root-key-sentinel-is-ta-") {
            (rest, true)
        } else {
            (text.strip_prefix("root-key-sentinel-not-ta-")?, false)
        };
        if tag.len() != 5 || !tag.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let tag = tag.parse::<u16>().ok()?;
        Some(if is_ta {
            RootKeySentinel::IsTa(tag)
        } else {
            RootKeySentinel::NotTa(tag)
        })
    }

    /// Whether to answer SERVFAIL, given the root anchors trusted now.
    pub fn fails(self, anchors: &[Ds]) -> bool {
        match self {
            RootKeySentinel::IsTa(tag) => !anchors.iter().any(|ds| ds.key_tag == tag),
            RootKeySentinel::NotTa(tag) => anchors.iter().any(|ds| ds.key_tag == tag),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/chain.rs"]
mod tests;
