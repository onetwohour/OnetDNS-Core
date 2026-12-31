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

pub(crate) fn is_closer(cand: &Name, cur: &Name) -> bool {
    cand.num_labels() > cur.num_labels() && is_within(cand, cur)
}

/// NS records in the answer are about the zone itself.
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

/// RFC 9156: a server of both parent and child answers from the child, which is a cut too.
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

/// The signer of the RRSIGs or the owner of the SOA names the zone that answered.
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

pub(crate) fn is_type_or_rrsig_over(record: &Record, rtype: RecordType) -> bool {
    record.rtype == rtype
        || record.rtype == RecordType::RRSIG
            && onetdns_dnssec::Rrsig::from_record(record)
                .is_some_and(|signature| signature.type_covered == rtype.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Terminal {
    Answer,
    Denial,
    DnameOverflow,
}

impl Terminal {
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

/// Any server's NXDOMAIN without AA could delete arbitrary names.
pub(crate) fn is_authoritative_negative(resp: &Message, qname: &Name, zone: &Name) -> bool {
    resp.header.authoritative && has_relevant_soa(resp, qname, zone)
}

/// RFC 2308 lists this shape as NODATA, and load balancers send it.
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

pub(crate) fn is_terminal_response(resp: &Message, qname: &Name, zone: &Name) -> bool {
    resp.header.rcode == ResponseCode::NoError.0
        && (is_authoritative_negative(resp, qname, zone)
            || is_bare_authoritative_nodata(resp, qname, zone))
}

/// Unrelated records would poison the cache. NSEC stays, as wildcards need it.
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
