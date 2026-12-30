//! How a response becomes the message a client gets, the same whichever path answers it.

use std::sync::atomic::{AtomicU64, Ordering};

use onetdns_proto::{Edns, Message, Writer};

use crate::{Transmit, Transport};

/// Largest UDP response this server sends, whatever size the client offers.
pub const SERVER_UDP_MAX: usize = onetdns_proto::UNFRAGMENTED_UDP_PAYLOAD as usize;

/// RFC 1035 limit for queries without EDNS. A larger answer must be truncated with TC set; a path
/// that ignores this sends answers the client cannot receive.
pub const NON_EDNS_UDP_MAX: usize = 512;

/// The longest answer a DNSCrypt packet over TCP carries: 48 bytes of its two-byte length go to the
/// envelope, and padding of at least one byte fills the rest up to a multiple of 64.
pub const DNSCRYPT_TCP_MAX: usize = (u16::MAX as usize - 48) / 64 * 64 - 1;

/// Encodes `response` for `transport`: cut to what the client can take, or whole.
pub fn encode_for<'w>(
    transport: Transport,
    request: &Message,
    response: &Message,
    writer: &'w mut Writer,
) -> &'w [u8] {
    match transport {
        Transport::Do53Udp => encode_limited(request, response, writer),
        // The query packet limits the answer, and so `writer`; EDNS does not.
        Transport::DnsCryptUdp => {
            let limit = writer.limit();
            encode_within(request, response, writer, limit)
        }
        Transport::DnsCryptTcp => encode_within(request, response, writer, DNSCRYPT_TCP_MAX),
        _ => {
            if !encode(response, writer) {
                let encoded = encode(&encoding_failure_response(request, response), writer);
                debug_assert!(encoded, "The fixed minimal SERVFAIL must always encode");
            }
            &writer.buf
        }
    }
}

/// A response that goes out as one datagram, cut to fit its limit.
pub struct Datagram<'a> {
    request: &'a Message,
    writer: &'a mut Writer,
    limit: usize,
}

impl<'a> Datagram<'a> {
    /// Within the size the request negotiated.
    pub fn new(request: &'a Message, writer: &'a mut Writer) -> Self {
        Self::within(request, writer, max_udp(request))
    }

    /// Within `limit`: DNSCrypt limits by the query packet length, not the negotiated EDNS size.
    pub fn within(request: &'a Message, writer: &'a mut Writer, limit: usize) -> Self {
        Datagram {
            request,
            writer,
            limit,
        }
    }
}

impl Transmit for Datagram<'_> {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        Some(encode_within(
            self.request,
            response,
            self.writer,
            self.limit,
        ))
    }
}

/// The first that fits of the whole response, one cut with TC, that without the additional
/// section, that without the question, and a minimal SERVFAIL.
pub fn encode_limited<'w>(
    request: &Message,
    response: &Message,
    writer: &'w mut Writer,
) -> &'w [u8] {
    encode_within(request, response, writer, max_udp(request))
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

/// 512 without EDNS. Capped at the server limit: large responses fragment and get lost on the
/// path, and raise the amplification factor.
pub fn max_udp(req: &Message) -> usize {
    req.opt()
        .and_then(Edns::from_record)
        .map(|e| usize::from(e.udp_payload.max(NON_EDNS_UDP_MAX as u16)).min(SERVER_UDP_MAX))
        .unwrap_or(NON_EDNS_UDP_MAX)
}

/// Keeps the flags and rcode: truncation is about size, so the retry over TCP must not see
/// another verdict.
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

/// Staying silent would leave the client waiting for its timeout. Without a question it always
/// encodes, and it keeps the handler's RA, which says what the server offers.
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
