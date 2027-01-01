use std::time::Duration;

use onetdns_proto::{Message, Record, RecordType};

/// Unrelated records would let anyone plant a nonexistence answer.
pub(super) fn negative_soa_minimum(
    request: &Message,
    answers: &[Record],
    authorities: &[Record],
) -> Option<u32> {
    let qclass = request.questions.first()?.qclass;
    let terminal = onetdns_proto::alias::chain_end(request, answers)?;
    authorities
        .iter()
        .filter(|record| record.class == qclass && terminal.ends_with_ignore_case(&record.name))
        .filter_map(Record::negative_ttl)
        .min()
}

/// Caching past signature expiry would serve expired signatures as validated.
pub(crate) fn dnssec_ttl_cap(
    answers: &[Record],
    authorities: &[Record],
    additionals: &[Record],
) -> Option<u32> {
    let now = onetdns_core::unix_now() as u32;
    answers
        .iter()
        .chain(authorities)
        .chain(additionals)
        .filter(|record| record.rtype == RecordType::RRSIG)
        .filter_map(|record| {
            let signature = onetdns_dnssec::Rrsig::from_record(record)?;
            if !onetdns_dnssec::rrsig_time_valid(&signature, now) {
                return None;
            }
            let covered_ttl = answers
                .iter()
                .chain(authorities)
                .chain(additionals)
                .filter(|covered| {
                    covered.class == record.class
                        && covered.rtype.0 == signature.type_covered
                        && covered.name.eq_ignore_case(&record.name)
                })
                .map(|covered| covered.ttl)
                .min()?;
            Some((record.ttl, covered_ttl, signature))
        })
        .map(|(rrsig_ttl, covered_ttl, signature)| {
            rrsig_ttl.min(covered_ttl).min(signature.lifetime(now))
        })
        .min()
}

fn rrsig_record_ttl_cap(
    answers: &[Record],
    authorities: &[Record],
    additionals: &[Record],
) -> (bool, Option<u32>) {
    let mut has_rrsig = false;
    let mut cap: Option<u32> = None;
    let mut observed_now: Option<u32> = None;
    for record in answers.iter().chain(authorities).chain(additionals) {
        if record.rtype != RecordType::RRSIG {
            continue;
        }
        has_rrsig = true;
        let now = *observed_now.get_or_insert_with(|| onetdns_core::unix_now() as u32);
        let Some(signature) = onetdns_dnssec::Rrsig::from_record(record) else {
            continue;
        };
        if !onetdns_dnssec::rrsig_time_valid(&signature, now) {
            continue;
        }
        let ttl = record.ttl.min(signature.lifetime(now));
        cap = Some(cap.map_or(ttl, |current| current.min(ttl)));
    }
    (has_rrsig, cap)
}

/// AD alone cannot decide: CD queries can bring signed answers with AD=0.
pub(crate) fn cache_dnssec_ttl_cap(
    authentic: bool,
    answers: &[Record],
    authorities: &[Record],
    additionals: &[Record],
) -> Option<u32> {
    let (has_rrsig, signature_cap) = rrsig_record_ttl_cap(answers, authorities, additionals);
    if !has_rrsig {
        return (!authentic).then_some(u32::MAX);
    }
    let signature_cap = signature_cap?;
    if !authentic {
        return Some(
            signature_cap
                .min(dnssec_ttl_cap(answers, authorities, additionals).unwrap_or(u32::MAX)),
        )
        .filter(|ttl| *ttl > 0);
    }
    let authenticated_cap = dnssec_ttl_cap(answers, authorities, additionals)?;
    let cap = signature_cap.min(authenticated_cap);
    if cap == 0 {
        None
    } else {
        Some(cap)
    }
}

/// RFC 9520.
pub(super) const FAILURE_CACHE_MIN_TTL: Duration = Duration::from_secs(1);
/// RFC 9520.
pub(super) const FAILURE_CACHE_MAX_TTL: Duration = Duration::from_secs(300);

/// RFC 9520: each repeat doubles it.
pub(crate) fn failure_ttl(previous: Option<Duration>) -> Duration {
    previous.map_or(FAILURE_CACHE_MIN_TTL, |ttl| {
        ttl.saturating_mul(2).min(FAILURE_CACHE_MAX_TTL)
    })
}

#[cfg(test)]
#[path = "../../tests/unit/cache/ttl.rs"]
mod tests;
