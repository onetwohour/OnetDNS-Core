use std::collections::{HashMap, HashSet};

use onetdns_proto::{Name, Record, RecordType};

use crate::records::{digest, ds_digest_input, Dnskey, Ds, Rrsig};
use crate::verify::{
    accept_expired_now, ds_is_supported, is_post_quantum, rrsig_applies_to_rrset,
    rrsig_time_valid_accepting, signature_algorithm_supported, validate_rrset_shape,
    verify_rrsig_crypto,
};
use crate::DnssecError;

/// RFC 4034: a tag can name two keys, so a verified signature may follow one wrong key.
#[derive(Debug, Default)]
pub struct VerificationBudget {
    verified: usize,
    failed: usize,
}

impl VerificationBudget {
    pub fn new() -> Self {
        Self::default()
    }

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

/// Accepts any signer; callers that know the apex use `validate_rrset_in_zone`.
pub fn validate_rrset(
    rrset: &[Record],
    rrsigs: &[Rrsig],
    keys: &[Dnskey],
    now: u32,
) -> Result<(), DnssecError> {
    let mut budget = VerificationBudget::new();
    validate_rrset_for_signer(rrset, rrsigs, keys, now, None, &mut budget, |_, _| true)
}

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

/// Stricter than RFC 6840: a post-quantum DS admits only post-quantum keys.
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

/// RFC 4035: those that can be used; with none of them the child counts as unsigned.
pub fn validate_ds_set(
    records: &[Record],
    rrsigs: &[Rrsig],
    parent_keys: &[Dnskey],
    parent: &Name,
    now: u32,
) -> Result<Vec<Ds>, DnssecError> {
    validate_rrset_in_zone(records, rrsigs, parent_keys, parent, now)?;
    let set = records.iter().filter_map(Ds::from_record);
    Ok(set.filter(ds_is_supported).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKeySentinel {
    IsTa(u16),
    NotTa(u16),
}

impl RootKeySentinel {
    /// RFC 8509: the key tag is five digits, zero-padded.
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
