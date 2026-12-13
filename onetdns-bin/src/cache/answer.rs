//! Answer checks and response shaping on the way into and out of the cache. The question must
//! actually be answered, and authority records covering a negative answer must cover the queried
//! name. Responses are built from cached content, and a shared result gets this request's ID and
//! question.

use onetdns_proto::{Header, Message, RData, Record, ResponseCode};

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

/// Only authority records covering the queried name count; accepting unrelated ones would let
/// anyone plant a nonexistence answer in this cache.
pub(super) fn negative_soa_minimum(
    request: &Message,
    answers: &[Record],
    authorities: &[Record],
) -> Option<u32> {
    let qclass = request.questions.first()?.qclass;
    let terminal = onetdns_proto::alias::chain_end(request, answers)?;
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
            recursion_available: false,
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
