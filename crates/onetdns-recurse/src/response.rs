//! Classifies a response as an answer, a referral, or unusable, and checks bailiwick.

use onetdns_proto::{DnsClass, Message, Name, RData, Record, RecordType, ResponseCode};

use crate::alias::{cname_owner_is_valid, cname_target, dname_rewrite};
use crate::walk::NextQuery;

pub(crate) fn is_within(name: &Name, zone: &Name) -> bool {
    name.ends_with_ignore_case(zone)
}

/// Left in place, it could hijack names.
pub(crate) fn strip_out_of_bailiwick_dnames(resp: &mut Message, zone: &Name) {
    resp.answers
        .retain(|r| !matches!(r.rdata, RData::Dname(_)) || is_within(&r.name, zone));
}

/// One of the conditions for following a referral.
pub(crate) fn is_closer(cand: &Name, cur: &Name) -> bool {
    cand.num_labels() > cur.num_labels() && is_within(cand, cur)
}

/// Looks only at authority NS; answer NS is about the zone itself, not a delegation.
pub(crate) fn extract_referral(resp: &Message, qname: &Name) -> (Option<Name>, Vec<Name>) {
    if resp.header.rcode != ResponseCode::NoError.0
        || resp.header.authoritative
        || !resp.answers.is_empty()
    {
        return (None, vec![]);
    }
    let mut best: Option<Name> = None;
    for r in &resp.authorities {
        if r.class != DnsClass::IN {
            continue;
        }
        if let RData::Ns(_) = &r.rdata {
            if is_within(qname, &r.name)
                && best
                    .as_ref()
                    .is_none_or(|b| r.name.num_labels() > b.num_labels())
            {
                best = Some(r.name.clone());
            }
        }
    }
    let zone = match best {
        Some(z) => z,
        None => return (None, vec![]),
    };
    let ns: Vec<Name> = resp
        .authorities
        .iter()
        .filter_map(|r| match &r.rdata {
            RData::Ns(n) if r.class == DnsClass::IN && r.name.eq_ignore_case(&zone) => {
                Some(n.clone())
            }
            _ => None,
        })
        .collect();
    (Some(zone), ns)
}

/// When one server serves parent and child, it answers from the child, so the cut's NS comes in
/// the answer section rather than a referral's authority section; RFC 9156 treats that as a cut
/// too. Not following it would mistake the current zone for the parent and discard a negative
/// answer carrying the child's SOA as irrelevant. The name asked must be deeper than the current
/// zone; the zone's own apex NS is not a cut. Returns the cut's name server names.
pub(crate) fn answer_zone_cut(resp: &Message, plan: &NextQuery, zone: &Name) -> Option<Vec<Name>> {
    if plan.is_final
        || plan.mtype != RecordType::NS
        || resp.header.rcode != ResponseCode::NoError.0
        || !resp.header.authoritative
        || !is_closer(&plan.mname, zone)
    {
        return None;
    }
    let ns: Vec<Name> = resp
        .answers
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Ns(target)
                if record.class == DnsClass::IN && record.name.eq_ignore_case(&plan.mname) =>
            {
                Some(target.clone())
            }
            _ => None,
        })
        .collect();
    (!ns.is_empty()).then_some(ns)
}

/// A final answer from a zone below the current one, served by the same server: no NS query
/// showed the cut, because the query name is the child's apex or minimization was abandoned. The
/// answer still names its zone, as the signer of its RRSIGs or the owner of a negative answer's
/// SOA. Returns the shallowest such zone; a deeper one is found from there.
pub(crate) fn hidden_zone_cut(resp: &Message, qname: &Name, zone: &Name) -> Option<Name> {
    if !resp.header.authoritative {
        return None;
    }
    let signers = resp
        .answers
        .iter()
        .chain(&resp.authorities)
        .filter_map(onetdns_dnssec::Rrsig::from_record)
        .map(|signature| signature.signer);
    let soa_owners = resp
        .authorities
        .iter()
        .filter(|record| record.rtype == RecordType::SOA && record.class == DnsClass::IN)
        .map(|record| record.name.clone());
    signers
        .chain(soa_owners)
        .filter(|apex| is_closer(apex, zone) && is_within(qname, apex))
        .min_by_key(Name::num_labels)
}

pub(crate) fn has_direct_qtype_answer(resp: &Message, qname: &Name, qtype: RecordType) -> bool {
    resp.answers.iter().any(|record| {
        record.class == DnsClass::IN
            && record.name.eq_ignore_case(qname)
            && (qtype == RecordType::ANY || record.rtype == qtype)
    })
}

/// A record of `rtype`, or an RRSIG over that type.
pub(crate) fn is_type_or_rrsig_over(record: &Record, rtype: RecordType) -> bool {
    record.rtype == rtype
        || record.rtype == RecordType::RRSIG
            && onetdns_dnssec::Rrsig::from_record(record)
                .is_some_and(|signature| signature.type_covered == rtype.0)
}

/// How a resolution ends, which decides what is validated and what of the response is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Terminal {
    /// An RRset at the name: the one asked for, or an alias leading on.
    Answer,
    /// NXDOMAIN or NODATA.
    Denial,
    /// YXDOMAIN: a DNAME's substitution would exceed the name length.
    DnameOverflow,
}

impl Terminal {
    /// For a response in which no alias leads on from `qname`.
    pub(crate) fn of(response: &Message, qname: &Name, qtype: RecordType) -> Self {
        if is_dname_yxdomain(response, qname) {
            Self::DnameOverflow
        } else if response.header.rcode == ResponseCode::NoError.0
            && has_direct_qtype_answer(response, qname, qtype)
        {
            Self::Answer
        } else {
            Self::Denial
        }
    }
}

/// A DNAME result exceeding the name length gives YXDOMAIN, also a final answer.
pub(crate) fn is_dname_yxdomain(resp: &Message, qname: &Name) -> bool {
    resp.header.rcode == ResponseCode::YXDomain.0
        && resp.header.authoritative
        && resp.answers.iter().any(|record| {
            record.class == DnsClass::IN
                && matches!(record.rdata, RData::Dname(_))
                && record.name.num_labels() < qname.num_labels()
                && qname
                    .suffix(record.name.num_labels())
                    .eq_ignore_case(&record.name)
        })
}

/// The basis of a negative answer.
fn has_relevant_soa(resp: &Message, qname: &Name, zone: &Name) -> bool {
    is_within(qname, zone)
        && resp.authorities.iter().any(|record| {
            record.rtype == RecordType::SOA
                && record.class == DnsClass::IN
                && record.name.eq_ignore_case(zone)
        })
}

fn has_relevant_alias(resp: &Message, qname: &Name) -> bool {
    cname_target(resp, qname).is_some() || dname_rewrite(resp, qname).is_some()
}

pub(crate) fn is_relevant_positive(resp: &Message, qname: &Name, qtype: RecordType) -> bool {
    resp.header.rcode == ResponseCode::NoError.0
        && resp.header.authoritative
        && cname_owner_is_valid(resp, qname)
        && (has_direct_qtype_answer(resp, qname, qtype) || has_relevant_alias(resp, qname))
}

/// Requires the AA bit and zone relevance; accepting any server's NXDOMAIN would let anyone
/// delete arbitrary names.
pub(crate) fn is_authoritative_negative(resp: &Message, qname: &Name, zone: &Name) -> bool {
    resp.header.authoritative && has_relevant_soa(resp, qname, zone)
}

/// RFC 2308 lists this shape as a form of NODATA. Load-balancing authorities often give an alias
/// for A and answer other types this way; refusing it would make every server of the zone look
/// failed and end in SERVFAIL. Without an SOA there is no negative TTL, and the cache layer
/// declines to store it. In a signed zone the denial validation requires an SOA, so it is bogus.
fn is_bare_authoritative_nodata(resp: &Message, qname: &Name, zone: &Name) -> bool {
    resp.header.rcode == ResponseCode::NoError.0
        && resp.header.authoritative
        && is_within(qname, zone)
        && resp.answers.is_empty()
        && !resp
            .authorities
            .iter()
            .any(|record| matches!(record.rtype, RecordType::NS | RecordType::SOA))
}

fn retryable_rcode(rcode: u16) -> bool {
    matches!(
        rcode,
        code if code == ResponseCode::FormErr.0
            || code == ResponseCode::ServFail.0
            || code == ResponseCode::NotImp.0
            || code == ResponseCode::Refused.0
    )
}

/// The ID and question must match what this server sent, and the rcode must be usable; otherwise
/// the next server is tried. A negative answer from a zone below the current one is usable because
/// it shows a cut; it is asked again from that zone.
pub(crate) fn response_usable_for_iteration(resp: &Message, query: &Message, zone: &Name) -> bool {
    let Some(question) = query.questions.first() else {
        return false;
    };
    if retryable_rcode(resp.header.rcode) {
        return false;
    }
    match resp.header.rcode {
        code if code == ResponseCode::NoError.0 => {
            is_relevant_positive(resp, &question.name, question.qtype)
                || is_authoritative_negative(resp, &question.name, zone)
                || is_bare_authoritative_nodata(resp, &question.name, zone)
                || extract_referral(resp, &question.name)
                    .0
                    .is_some_and(|child| is_closer(&child, zone))
                || hidden_zone_cut(resp, &question.name, zone).is_some()
        }
        code if code == ResponseCode::NXDomain.0 => {
            is_authoritative_negative(resp, &question.name, zone)
                || hidden_zone_cut(resp, &question.name, zone).is_some()
        }

        code if code == ResponseCode::YXDomain.0 => is_dname_yxdomain(resp, &question.name),
        _ => false,
    }
}

/// NODATA, for example.
pub(crate) fn is_terminal_response(resp: &Message, qname: &Name, zone: &Name) -> bool {
    resp.header.rcode == ResponseCode::NoError.0
        && (is_authoritative_negative(resp, qname, zone)
            || is_bare_authoritative_nodata(resp, qname, zone))
}

/// Keeps only records related to the query name and zone; passing on unrelated records an
/// upstream added would poison the cache. NSEC and NSEC3 of the zone stay with an answer too, as
/// the proof a wildcard expansion needs.
pub(crate) fn sanitize_terminal_response(
    response: &mut Message,
    qname: &Name,
    qtype: RecordType,
    terminal: Terminal,
    proof_zone: Option<&Name>,
) {
    match terminal {
        Terminal::Answer => response.answers.retain(|record| {
            record.class == DnsClass::IN
                && record.name.eq_ignore_case(qname)
                && (qtype == RecordType::ANY || is_type_or_rrsig_over(record, qtype))
        }),
        Terminal::Denial => response.answers.clear(),
        Terminal::DnameOverflow => response.answers.retain(|record| {
            record.class == DnsClass::IN && is_type_or_rrsig_over(record, RecordType::DNAME)
        }),
    }
    let proof_zone = proof_zone.filter(|_| terminal != Terminal::DnameOverflow);
    response.authorities.retain(|record| {
        let Some(zone) = proof_zone else {
            return false;
        };
        if record.class != DnsClass::IN || !is_within(&record.name, zone) {
            return false;
        }
        let apex_soa = |rtype: RecordType| {
            terminal == Terminal::Denial
                && rtype == RecordType::SOA
                && record.name.eq_ignore_case(zone)
        };
        match record.rtype {
            RecordType::NSEC | RecordType::NSEC3 => true,
            RecordType::RRSIG => {
                onetdns_dnssec::Rrsig::from_record(record).is_some_and(|signature| {
                    let covered = RecordType(signature.type_covered);
                    matches!(covered, RecordType::NSEC | RecordType::NSEC3) || apex_soa(covered)
                })
            }
            rtype => apex_soa(rtype),
        }
    });
    response
        .additionals
        .retain(|record| record.rtype == RecordType::OPT);
}

#[cfg(test)]
#[path = "../tests/unit/response.rs"]
mod tests;
