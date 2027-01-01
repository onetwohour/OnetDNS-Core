use std::net::IpAddr;

use onetdns_proto::{Message, Name, RData, Record, RecordType, ResponseCode};

pub fn retarget(response: &mut Message, request: &Message) {
    response.header.id = request.header.id;
    response.header.response = true;
    response.header.opcode = request.header.opcode;
    response.header.recursion_desired = request.header.recursion_desired;
    response.header.checking_disabled = request.header.checking_disabled;
    let same_questions = response.questions.len() == request.questions.len()
        && response
            .questions
            .iter()
            .zip(&request.questions)
            .all(|(response, request)| {
                response.name == request.name
                    && response.qtype == request.qtype
                    && response.qclass == request.qclass
            });
    if !same_questions {
        response.questions.clone_from(&request.questions);
    }
}

/// A client that set DO needs these to validate.
fn is_denial_proof(record: &Record) -> bool {
    let proves = |rtype: RecordType| matches!(rtype, RecordType::NSEC | RecordType::NSEC3);
    proves(record.rtype)
        || record.rtype == RecordType::RRSIG
            && matches!(&record.rdata, RData::Unknown(_, raw)
                if raw.len() >= 2 && proves(RecordType(u16::from_be_bytes([raw[0], raw[1]]))))
}

pub fn minimize(response: &mut Message) {
    response.authorities.retain(is_denial_proof);
    response.additionals.retain(|r| r.rtype == RecordType::OPT);
}

pub(crate) fn rdata_ip(rd: &RData) -> Option<IpAddr> {
    match rd {
        RData::A(a) => Some(IpAddr::V4(*a)),
        RData::Aaaa(a) => Some(IpAddr::V6(*a)),
        _ => None,
    }
}

pub fn answer_ips(answers: &[Record]) -> impl Iterator<Item = IpAddr> + Clone + '_ {
    answers.iter().filter_map(|record| rdata_ip(&record.rdata))
}

pub fn base_response(request: &Message) -> Message {
    let mut m = Message::default();
    m.header.id = request.header.id;
    m.header.response = true;
    m.header.opcode = request.header.opcode;
    m.header.recursion_desired = request.header.recursion_desired;
    m.questions = request.questions.clone();
    m
}

pub fn error_resp(request: &Message, code: ResponseCode) -> Message {
    let mut m = base_response(request);
    m.header.rcode = code.0;
    m
}

pub(crate) fn local_only_negative_response(request: &Message, qname: &Name, ttl: u32) -> Message {
    policy_negative_resp(request, qname, ResponseCode::NXDomain, ttl)
}

thread_local! {
    // Once per thread, as a shared refcount would bounce between cores.
    static POLICY_SOA_NAMES: (Name, Name) = (
        Name::from_str("blocked.invalid").unwrap_or_else(|_| Name::root()),
        Name::from_str("hostmaster.blocked.invalid").unwrap_or_else(|_| Name::root()),
    );
}

pub fn policy_negative_resp(
    request: &Message,
    qname: &Name,
    code: ResponseCode,
    ttl: u32,
) -> Message {
    let mut response = error_resp(request, code);
    let (mname, rname) = POLICY_SOA_NAMES.with(|(mname, rname)| (mname.clone(), rname.clone()));
    response
        .authorities
        .push(negative_soa(qname.clone(), mname, rname, ttl));
    response
}

/// RFC 2308: a client reads only its TTL and `minimum`.
pub fn negative_soa(owner: Name, mname: Name, rname: Name, ttl: u32) -> Record {
    Record::new(
        owner,
        ttl,
        RData::soa(onetdns_proto::Soa {
            mname,
            rname,
            serial: 1,
            refresh: ttl,
            retry: ttl,
            expire: ttl,
            minimum: ttl,
        }),
    )
}

/// This server validated nothing here and is no authority, so AD and AA go.
pub(crate) fn forwarded_answer(request: &Message, mut response: Message) -> Message {
    response.header.id = request.header.id;
    response.header.authentic_data = false;
    response.header.authoritative = false;
    normalize_response_ttls(&mut response);
    response
}

pub(crate) fn recursed_answer(request: &Message, mut response: Message) -> Message {
    response.header.id = request.header.id;
    response.questions.clone_from(&request.questions);
    normalize_response_ttls(&mut response);
    response
}

/// RFC 2181. Before the response splits, as wire bytes skip the output path.
fn normalize_response_ttls(response: &mut Message) {
    onetdns_proto::normalize_ttls(&mut response.answers);
    onetdns_proto::normalize_ttls(&mut response.authorities);
    onetdns_proto::normalize_ttls(&mut response.additionals);
}

const NSEC3PARAM: RecordType = RecordType(51);

/// Without DNSKEY and DS, which clients ask for directly.
fn is_dnssec_only_type(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | NSEC3PARAM
    )
}

/// RFC 4035: only what the client did not ask for.
pub(crate) fn strip_dnssec_unless_requested(request: &Message, response: &mut Message) {
    let carries_dnssec = |section: &[Record]| {
        section
            .iter()
            .any(|record| is_dnssec_only_type(record.rtype))
    };
    if !carries_dnssec(&response.answers)
        && !carries_dnssec(&response.authorities)
        && !carries_dnssec(&response.additionals)
    {
        return;
    }
    if request.dnssec_ok() {
        return;
    }
    let keep = |record: &Record| !is_dnssec_only_type(record.rtype);
    let asked = request.questions.first().map(|question| question.qtype);
    response
        .answers
        .retain(|record| keep(record) || Some(record.rtype) == asked);
    response.authorities.retain(keep);
    response.additionals.retain(keep);
}

pub(crate) fn cap_message_ttls(message: &mut Message, cap: u32) {
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
    {
        if record.rtype != RecordType::OPT {
            record.ttl = record.ttl.min(cap);
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/answer.rs"]
mod tests;
