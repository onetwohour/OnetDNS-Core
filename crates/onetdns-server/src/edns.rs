use std::borrow::Cow;

use onetdns_core::{ClientInfo, Transport};
use onetdns_dnssec::tsig::TSIG_TYPE;
use onetdns_proto::{ede_code, Edns, Message, Name, ProtoError, Record, RecordType, ResponseCode};
use onetdns_resolver::answer::{error_resp, minimize};

use crate::{EdnsBuffer, NativeFeatures};

pub(crate) const OPT_COOKIE: u16 = 10;
pub(crate) const OPT_NSID: u16 = 3;

/// Whether an option means something only between the client and this server.
pub(crate) fn is_client_hop_option(code: u16) -> bool {
    matches!(
        code,
        OPT_COOKIE
            | OPT_NSID
            | onetdns_proto::EDNS_TCP_KEEPALIVE
            | onetdns_proto::EDNS_PADDING
            | onetdns_proto::EDNS_CLIENT_MAC
    )
}

/// The same question about `name`, without what only this server should read.
pub(super) fn for_resolver<'r>(request: &'r Message, name: &Name) -> Cow<'r, Message> {
    // Meaningless in a query; left in, they would split the cache key.
    let plain_header = !request.header.recursion_available && request.header.rcode == 0;
    if plain_header
        && request.questions.iter().all(|asked| asked.name == *name)
        && !request.additionals.iter().any(ends_here)
    {
        return Cow::Borrowed(request);
    }
    let mut asked = Message {
        header: request.header.clone(),
        questions: request.questions.clone(),
        additionals: request
            .opt()
            .map(strip_client_hop_edns)
            .into_iter()
            .collect(),
        ..Message::default()
    };
    for question in &mut asked.questions {
        question.name.clone_from(name);
    }
    asked.header.recursion_available = false;
    asked.header.rcode = 0;
    Cow::Owned(asked)
}

fn ends_here(record: &Record) -> bool {
    record.rtype == RecordType(250)
        || Edns::options_in(record).any(|(code, _)| is_client_hop_option(code))
}

fn strip_client_hop_edns(opt: &Record) -> Record {
    let edns = Edns::from_record(opt).filter(|_| ends_here(opt));
    let Some(mut edns) = edns else {
        return opt.clone();
    };
    edns.options
        .retain(|(code, _)| !is_client_hop_option(*code));
    edns.try_to_record()
        .expect("A record with EDNS options removed cannot be larger than the original")
}

/// RFC 6891. `Err` is the BADVERS response.
pub(crate) fn negotiate_edns(
    request: &Message,
    buffer: EdnsBuffer,
) -> Result<Option<Edns>, Message> {
    let Some(opt) = request.opt() else {
        return Ok(None);
    };
    let edns = Some(base_edns(request, buffer));
    if opt.ttl >> 16 & 0xff != 0 {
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
    let sent = |code| {
        Edns::options_in(request.opt()?)
            .find(|&(sent, _)| sent == code)
            .map(|(_, data)| data)
    };
    let kept_open = matches!(client.transport, Transport::Do53Tcp | Transport::DoT);
    if let (true, Some(edns), Some(timeout)) = (kept_open, &mut edns, f.tcp_keepalive_100ms) {
        if sent(onetdns_proto::EDNS_TCP_KEEPALIVE).is_some() {
            edns.set_tcp_keepalive(timeout);
        }
    }
    if let Some(keeper) = &f.cookies.keeper {
        let strict = f.cookies.strict && client.transport == Transport::Do53Udp;
        match sent(OPT_COOKIE) {
            Some(cookie) => {
                let Some(check) = keeper.parse_and_validate(cookie, client.source_ip) else {
                    return Err(finalize(error_resp(request, ResponseCode::FormErr), edns));
                };
                let cookie = keeper.response_cookie(&check.client, client.source_ip);
                if let Some(edns) = &mut edns {
                    edns.options.push((OPT_COOKIE, cookie));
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
        if sent(OPT_NSID).is_some() {
            edns.options.push((OPT_NSID, nsid.clone()));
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
    let edns = request.opt().map(|_| base_edns(request, buffer));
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

/// False if it became SERVFAIL. Not on a signed response, as the MAC covers RA too.
pub(crate) fn postprocess(f: &NativeFeatures, msg: &mut Message, request: &Message) -> bool {
    let extended = extend(f, msg, request);
    if let Err(error) = &extended {
        onetdns_core::error!(event = "dns.response_postprocess_failed", %error,
            "EDNS post-processing of the response failed; replacing it with SERVFAIL");
        *msg = error_resp(request, ResponseCode::ServFail);
    }
    extended.is_ok()
}

fn extend(f: &NativeFeatures, msg: &mut Message, request: &Message) -> Result<(), ProtoError> {
    if msg
        .additionals
        .last()
        .is_some_and(|record| record.rtype == RecordType(TSIG_TYPE))
    {
        return Ok(());
    }
    msg.header.recursion_available = f.recursion_available(msg.header.opcode);
    // An alias ending in no data or a referral leaves the SOA or NS the client needs.
    if f.chains.minimal_responses
        && msg.header.rcode == ResponseCode::NoError.0
        && onetdns_proto::alias::answers_question(request, &msg.answers)
    {
        minimize(msg);
    }

    // RFC 7871: the option goes back exactly when the query had one.
    if f.ecs_in_use {
        if let Some(echo) = request
            .opt()
            .and_then(Edns::from_record)
            .and_then(|e| e.client_subnet().map(<[u8]>::to_vec))
            .and_then(|raw| echoed_client_subnet(&raw))
        {
            msg.set_client_subnet(echo)?;
        }
    }

    if f.padding_block > 0 && request.requested_padding() {
        msg.pad_to(f.padding_block)?;
    }
    Ok(())
}

pub(crate) fn finalize(mut msg: Message, edns: Option<Edns>) -> Message {
    // RFC 6891 and RFC 8945: both belong to the exchange with the upstream alone.
    msg.additionals
        .retain(|record| !matches!(record.rtype, RecordType::OPT | RecordType(TSIG_TYPE)));
    if let Some(e) = edns {
        msg.additionals.push(
            e.try_to_record()
                .expect("Response EDNS limited internally can always be encoded"),
        );
    }
    msg
}

/// Reason codes of the upstream go on unless one overflows the OPT.
pub(crate) fn finalize_answer(answer: Message, mut edns: Option<Edns>) -> Message {
    if let (Some(edns), Some(opt)) = (&mut edns, answer.opt()) {
        let size = |data: &[u8]| 4 + data.len();
        let used: usize = edns.options.iter().map(|(_, data)| size(data)).sum();
        let mut room = usize::from(u16::MAX).saturating_sub(used);
        for (code, reason) in Edns::options_in(opt) {
            if code == onetdns_proto::EDE_OPTION && size(reason) <= room {
                room -= size(reason);
                edns.options.push((code, reason.to_vec()));
            }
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
        None if request.opt().is_some() => base_edns(request, buffer),
        None => return None,
    };
    e.push_ede(code, text);
    Some(e)
}

#[cfg(test)]
#[path = "../tests/unit/edns.rs"]
mod tests;
