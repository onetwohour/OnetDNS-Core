//! Answer checks and response shaping on the way into and out of the cache. The question must
//! actually be answered, and authority records covering a negative answer must cover the queried
//! name. Responses are built from cached content, and a shared result gets this request's ID and
//! question.

use onetdns_proto::{Header, Message, Name, RData, Record, RecordType, ResponseCode};

/// A longer alias chain counts as unanswered, and so does a loop.
const MAX_ALIASES: usize = 16;

/// Subtracts the elapsed time and drops expired records.
pub(super) fn age_records(records: &mut Vec<Record>, elapsed_secs: u64) {
    records.retain_mut(|record| {
        let remaining = u64::from(record.ttl).saturating_sub(elapsed_secs);
        if remaining == 0 {
            false
        } else {
            record.ttl = remaining as u32;
            true
        }
    });
}

/// Follows aliases; false on a loop, or when an alias and other records share a name. Caching a
/// response for which this is false as a positive answer would let a peer that sent only unrelated
/// records occupy the cache.
pub(crate) fn has_requested_answer(request: &Message, answers: &[Record]) -> bool {
    let Some(question) = request.questions.first() else {
        return false;
    };
    let mut current = question.name.clone();
    for _ in 0..MAX_ALIASES {
        let Ok(alias) = next_alias(&current, question.qclass, answers) else {
            return false;
        };
        if answers.iter().any(|record| {
            record.class == question.qclass
                && record.name.eq_ignore_case(&current)
                && (question.qtype == RecordType::ANY || record.rtype == question.qtype)
        }) {
            return true;
        }
        let Some(next) = alias else {
            return false;
        };
        current = next;
    }
    false
}

pub(crate) fn terminal_answer_name(request: &Message, answers: &[Record]) -> Option<Name> {
    let question = request.questions.first()?;
    let mut current = question.name.clone();
    for _ in 0..MAX_ALIASES {
        match next_alias(&current, question.qclass, answers) {
            Ok(Some(next)) => current = next,
            Ok(None) => return Some(current),
            Err(()) => return None,
        }
    }
    None
}

/// Different aliases for one name, or an alias alongside other records, is an error: accepting it
/// would make the answer depend on which one is followed.
fn next_alias(
    current: &Name,
    qclass: onetdns_proto::DnsClass,
    answers: &[Record],
) -> Result<Option<Name>, ()> {
    let mut cname: Option<&Name> = None;
    for record in answers {
        if record.class != qclass || !record.name.eq_ignore_case(current) {
            continue;
        }
        if let RData::Cname(target) = &record.rdata {
            if cname.is_some_and(|existing| !existing.eq_ignore_case(target)) {
                return Err(());
            }
            cname = Some(target);
        }
    }
    if let Some(target) = cname {
        let beside_the_alias = answers.iter().any(|record| {
            record.class == qclass
                && record.name.eq_ignore_case(current)
                && !matches!(
                    record.rtype,
                    RecordType::CNAME | RecordType::RRSIG | RecordType::NSEC
                )
        });
        return if beside_the_alias {
            Err(())
        } else {
            Ok(Some(target.clone()))
        };
    }

    let Some(record) = answers
        .iter()
        .filter(|record| {
            record.class == qclass
                && matches!(&record.rdata, RData::Dname(_))
                && current.num_labels() > record.name.num_labels()
                && current
                    .suffix(record.name.num_labels())
                    .eq_ignore_case(&record.name)
        })
        .max_by_key(|record| record.name.num_labels())
    else {
        return Ok(None);
    };
    let RData::Dname(target) = &record.rdata else {
        return Ok(None);
    };
    if answers.iter().any(|candidate| {
        candidate.class == qclass
            && candidate.name.eq_ignore_case(&record.name)
            && matches!(
                &candidate.rdata,
                RData::Dname(other) if !other.eq_ignore_case(target)
            )
    }) {
        return Err(());
    }
    let prefix_len = current.num_labels() - record.name.num_labels();
    let mut labels: Vec<Vec<u8>> = current
        .labels()
        .take(prefix_len)
        .map(<[u8]>::to_vec)
        .collect();
    labels.extend(target.labels().map(<[u8]>::to_vec));
    Ok(Name::from_labels(labels).ok())
}

/// Only authority records covering the queried name count; accepting unrelated ones would let
/// anyone plant a nonexistence answer in this cache.
pub(super) fn negative_soa_minimum(
    request: &Message,
    answers: &[Record],
    authorities: &[Record],
) -> Option<u32> {
    let qclass = request.questions.first()?.qclass;
    let terminal = terminal_answer_name(request, answers)?;
    authorities
        .iter()
        .filter_map(|record| match &record.rdata {
            RData::Soa(soa)
                if record.class == qclass
                    && record.name.num_labels() <= terminal.num_labels()
                    && terminal
                        .suffix(record.name.num_labels())
                        .eq_ignore_case(&record.name) =>
            {
                Some(soa.minimum.min(record.ttl))
            }
            _ => None,
        })
        .min()
}

/// Without this request's ID and question, the client would not recognize the answer as its own.
pub(super) fn retarget(response: &mut Message, request: &Message) {
    response.header.id = request.header.id;
    response.header.opcode = request.header.opcode;
    response.header.recursion_desired = request.header.recursion_desired;
    response.header.checking_disabled = request.header.checking_disabled;
    response.questions.clone_from(&request.questions);
}

/// A response to `request` carrying `rcode` and the answer, authority and additional records.
pub(super) fn reply(
    request: &Message,
    rcode: u16,
    authentic: bool,
    [answers, authorities, additionals]: [Vec<Record>; 3],
) -> Message {
    Message {
        header: Header {
            id: request.header.id,
            response: true,
            opcode: request.header.opcode,
            authoritative: false,
            truncated: false,
            recursion_desired: request.header.recursion_desired,
            recursion_available: true,
            authentic_data: authentic,
            checking_disabled: request.header.checking_disabled,
            rcode,
        },
        questions: request.questions.clone(),
        answers,
        authorities,
        additionals,
    }
}

pub(super) fn servfail(request: &Message) -> Message {
    reply(request, ResponseCode::ServFail.0, false, Default::default())
}
