use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_proto::{Edns, Message, Writer};

use crate::Transport;

pub const SERVER_UDP_MAX: usize = onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD as usize;

/// RFC 1035's limit without EDNS.
pub const NON_EDNS_UDP_MAX: usize = 512;

pub fn encode_for<'w>(
    transport: Transport,
    request: &Message,
    response: &Message,
    writer: &'w mut Writer,
) -> &'w [u8] {
    let limit = answer_limit(transport, request, writer);
    match transport {
        Transport::Do53Udp | Transport::DnsCryptUdp | Transport::DnsCryptTcp => {
            encode_within(request, response, writer, limit)
        }
        _ => {
            if !encode(response, writer) {
                let encoded = encode(&encoding_failure_response(request, response), writer);
                debug_assert!(encoded, "The fixed minimal SERVFAIL must always encode");
            }
            &writer.buf
        }
    }
}

/// A DNSCrypt packet limits its answer; EDNS does not.
pub fn answer_limit(transport: Transport, request: &Message, writer: &Writer) -> usize {
    match transport {
        Transport::Do53Udp => writer.limit().min(max_udp(request)),
        _ => writer.limit(),
    }
}

fn encode_within<'w>(
    request: &Message,
    response: &Message,
    writer: &'w mut Writer,
    limit: usize,
) -> &'w [u8] {
    if !encode(response, writer) || writer.buf.len() > limit {
        encode_cut(request, response, writer, limit);
    }
    debug_assert!(writer.buf.len() <= limit);
    &writer.buf
}

fn encode_cut(request: &Message, response: &Message, writer: &mut Writer, limit: usize) {
    let mut response = truncated(request, response);
    if encode(&response, writer) && writer.buf.len() <= limit {
        return;
    }

    response.additionals.clear();
    if encode(&response, writer) && writer.buf.len() <= limit {
        return;
    }

    response.questions.clear();
    if !encode(&response, writer) {
        let encoded = encode(&encoding_failure_response(request, &response), writer);
        debug_assert!(encoded, "The fixed minimal SERVFAIL must always encode");
    }
}

fn encode(response: &Message, writer: &mut Writer) -> bool {
    writer.clear();
    response.try_encode_into(writer).is_ok()
}

/// Capped, as large answers fragment, get lost and amplify.
pub fn max_udp(req: &Message) -> usize {
    req.opt()
        .and_then(Edns::from_record)
        .map(|e| usize::from(e.udp_payload.max(NON_EDNS_UDP_MAX as u16)).min(SERVER_UDP_MAX))
        .unwrap_or(NON_EDNS_UDP_MAX)
}

/// Keeps the flags and rcode, so the retry over TCP sees no other verdict.
fn truncated(req: &Message, original: &Message) -> Message {
    let mut m = Message::default();
    m.header.id = req.header.id;
    m.header.response = true;
    m.header.opcode = req.header.opcode;
    m.header.authoritative = original.header.authoritative;
    m.header.recursion_desired = req.header.recursion_desired;
    m.header.recursion_available = original.header.recursion_available;
    m.header.authentic_data = original.header.authentic_data;
    m.header.checking_disabled = req.header.checking_disabled;
    m.header.rcode = original.header.rcode;
    m.header.truncated = true;
    m.questions = req.questions.clone();
    if let Some(opt) = original.opt() {
        m.additionals.push(opt.clone());
    }
    m
}

/// Without a question it always encodes. Silence would leave the client to its timeout.
fn encoding_failure_response(request: &Message, unencodable: &Message) -> Message {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        let qname = request
            .questions
            .first()
            .map(|question| question.name.to_ascii_lower())
            .unwrap_or_default();
        onetdns_core::error!(
            event = "dns.response_encode_failed",
            qname = %qname,
            count,
            "Could not encode the response; answered SERVFAIL"
        );
    }
    let mut response = Message::default();
    response.header.id = request.header.id;
    response.header.response = true;
    response.header.opcode = request.header.opcode;
    response.header.recursion_desired = request.header.recursion_desired;
    response.header.recursion_available = unencodable.header.recursion_available;
    response.header.checking_disabled = request.header.checking_disabled;
    response.header.rcode = onetdns_proto::ResponseCode::ServFail.0;
    response
}

#[cfg(test)]
#[path = "../tests/unit/encode.rs"]
mod tests;
