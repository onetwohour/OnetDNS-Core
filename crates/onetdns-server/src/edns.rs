use std::borrow::Cow;

use onetdns_core::{ClientInfo, Transport};
use onetdns_proto::{
    ede_code, Edns, Message, Name, Question, RecordType, ResponseCode, EDE_OPTION,
    EDNS_CLIENT_SUBNET, EDNS_PADDING, EDNS_TCP_KEEPALIVE,
};
use onetdns_resolver::answer::{error_resp, minimize};

use crate::{EdnsBuffer, NativeFeatures};

pub(crate) const OPT_COOKIE: u16 = 10;
pub(crate) const OPT_NSID: u16 = 3;

/// Whether an option means something only between the client and this server.
pub(crate) fn is_client_hop_option(code: u16) -> bool {
    matches!(
        code,
        OPT_COOKIE | OPT_NSID | EDNS_TCP_KEEPALIVE | EDNS_PADDING | onetdns_proto::EDNS_CLIENT_MAC
    )
}

/// The same question about `name`, without what only this server should read.
pub(super) fn for_resolver<'r>(request: &'r Message, name: &Name) -> Cow<'r, Message> {
    // Meaningless in a query; left in, they would split the cache key.
    let plain_header = !request.header.recursion_available && request.header.rcode == 0;
    let mut options = request.edns.iter().flat_map(|edns| edns.options.iter());
    if plain_header
        && request.asked().name == *name
        && request.additionals.is_empty()
        && !options.any(|(code, _)| is_client_hop_option(code))
    {
        return Cow::Borrowed(request);
    }
    let mut asked = Message {
        header: request.header.clone(),
        question: Some(Question {
            name: name.clone(),
            ..request.asked().clone()
        }),
        edns: request.edns.clone(),
        ..Message::default()
    };
    asked.header.recursion_available = false;
    asked.header.rcode = 0;
    if let Some(edns) = &mut asked.edns {
        edns.options.retain(|code| !is_client_hop_option(code));
    }
    Cow::Owned(asked)
}

/// RFC 6891. `Err` is the BADVERS response.
pub(crate) fn negotiate_edns(
    request: &Message,
    buffer: EdnsBuffer,
) -> Result<Option<Edns>, Message> {
    let Some(asked) = &request.edns else {
        return Ok(None);
    };
    let edns = Some(base_edns(request, buffer));
    if asked.version != 0 {
        let refused = error_resp(request, ResponseCode::BadVers);
        return Err(finalize(refused, edns));
    }
    Ok(edns)
}

pub(crate) fn base_edns(request: &Message, buffer: EdnsBuffer) -> Edns {
    Edns {
        udp_payload: buffer.0,
        dnssec_ok: request.dnssec_ok(),
        ..Edns::default()
    }
}

pub(crate) fn answer_edns(
    f: &NativeFeatures,
    request: &Message,
    client: &ClientInfo,
) -> Result<Option<Edns>, Message> {
    let mut edns = negotiate_edns(request, f.edns_buffer)?;
    let kept_open = matches!(client.transport, Transport::Do53Tcp | Transport::DoT);
    if let (true, Some(edns), Some(timeout)) = (kept_open, &mut edns, f.tcp_keepalive_100ms) {
        if request.option(EDNS_TCP_KEEPALIVE).is_some() {
            edns.options
                .push(EDNS_TCP_KEEPALIVE, &timeout.to_be_bytes());
        }
    }
    if let Some(keeper) = &f.cookies.keeper {
        let strict = f.cookies.strict && client.transport == Transport::Do53Udp;
        match request.option(OPT_COOKIE) {
            Some(cookie) => {
                let Some(check) = keeper.parse_and_validate(cookie, client.source_ip) else {
                    return Err(finalize(error_resp(request, ResponseCode::FormErr), edns));
                };
                let cookie = keeper.response_cookie(&check.client, client.source_ip);
                if let Some(edns) = &mut edns {
                    edns.options.push(OPT_COOKIE, &cookie);
                }
                if strict && !check.valid {
                    return Err(finalize(error_resp(request, ResponseCode::BadCookie), edns));
                }
            }
            None if strict => {
                // BADCOOKIE says nothing to a client that sent none; TC sends it to TCP.
                let mut truncated = error_resp(request, ResponseCode::NoError);
                truncated.header.truncated = true;
                return Err(finalize(truncated, edns));
            }
            None => {}
        }
    }
    if let (Some(edns), Some(nsid)) = (&mut edns, &f.nsid) {
        if request.option(OPT_NSID).is_some() {
            edns.options.push(OPT_NSID, nsid);
        }
    }
    Ok(edns)
}

pub(crate) type Reason = (u16, &'static str);

pub(crate) const BLOCKED: Reason = (ede_code::BLOCKED, "blocked by filter");
pub(crate) const NOT_ALLOWED: Reason = (ede_code::PROHIBITED, "access denied by ACL");
pub(crate) const OVER_RATE: Reason = (ede_code::PROHIBITED, "query rate limit exceeded");

pub(crate) fn edns_refusal(
    request: &Message,
    code: ResponseCode,
    buffer: EdnsBuffer,
    (reason, text): Reason,
) -> Message {
    let edns = with_ede(None, request, buffer, reason, text);
    finalize(error_resp(request, code), edns)
}

/// RFC 6891. Without it the peer drops to 512 bytes for every later query.
pub(crate) fn edns_error_resp(
    request: &Message,
    code: ResponseCode,
    buffer: EdnsBuffer,
) -> Message {
    let edns = request.edns.as_ref().map(|_| base_edns(request, buffer));
    finalize(error_resp(request, code), edns)
}

/// RFC 7871. SCOPE is 0, since every client gets the same answer.
fn echoed_client_subnet(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() < 4 {
        return None;
    }
    let source = raw[2];
    if usize::from(source).div_ceil(8) != raw.len() - 4 {
        return None;
    }
    let mut echo = raw.to_vec();
    echo[3] = 0;
    Some(echo)
}

/// Not on a signed response, as the MAC covers RA too.
pub(crate) fn postprocess(f: &NativeFeatures, msg: &mut Message, request: &Message) {
    let last = msg.additionals.last();
    if last.is_some_and(|record| record.rtype == RecordType::TSIG) {
        return;
    }
    msg.header.recursion_available = f.recursion_available(msg.header.opcode);
    // An alias ending in no data or a referral leaves the SOA or NS the client needs.
    if f.chains.minimal_responses
        && msg.header.rcode == ResponseCode::NoError.0
        && onetdns_proto::alias::answers_question(request, &msg.answers)
    {
        minimize(msg);
    }
    let Some(edns) = &mut msg.edns else {
        return;
    };
    // RFC 7871: the option goes back exactly when the query had one.
    if f.ecs_in_use {
        let sent = request.option(EDNS_CLIENT_SUBNET);
        if let Some(echo) = sent.and_then(echoed_client_subnet) {
            edns.options.push(EDNS_CLIENT_SUBNET, &echo);
        }
    }
    if f.padding_block > 0 && request.option(EDNS_PADDING).is_some() {
        edns.pad_to = f.padding_block;
    }
}

pub(crate) fn finalize(mut msg: Message, edns: Option<Edns>) -> Message {
    // RFC 6891 and RFC 8945: both belong to the exchange with the upstream alone.
    msg.additionals
        .retain(|record| record.rtype != RecordType::TSIG);
    msg.edns = edns;
    msg
}

/// Reason codes of the upstream go on unless one overflows the OPT.
pub(crate) fn finalize_answer(answer: Message, mut edns: Option<Edns>) -> Message {
    if let (Some(edns), Some(sent)) = (&mut edns, &answer.edns) {
        let sent = sent.options.iter();
        for (code, reason) in sent.filter(|(code, _)| *code == EDE_OPTION) {
            edns.options.push(code, reason);
        }
    }
    finalize(answer, edns)
}

pub(crate) fn ede_text(code: u16) -> &'static str {
    match code {
        ede_code::OTHER => "recursion limit exceeded",
        ede_code::DNSSEC_BOGUS => "DNSSEC validation failed",
        ede_code::NO_REACHABLE_AUTHORITY => "no reachable authority",
        ede_code::NETWORK_ERROR => "network error",
        _ => "",
    }
}

pub(crate) fn with_ede(
    edns: Option<Edns>,
    request: &Message,
    buffer: EdnsBuffer,
    code: u16,
    text: &str,
) -> Option<Edns> {
    let mut e = match edns {
        Some(e) => e,
        None if request.edns.is_some() => base_edns(request, buffer),
        None => return None,
    };
    e.push_ede(code, text);
    Some(e)
}

#[cfg(test)]
#[path = "../tests/unit/edns.rs"]
mod tests;
