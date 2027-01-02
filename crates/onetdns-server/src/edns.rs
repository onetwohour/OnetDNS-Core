use std::borrow::Cow;

use onetdns_core::{ClientInfo, RateDecision, RateLimiter, Transport};
use onetdns_proto::{
    ede_code, is_hop_by_hop, Edns, EdnsOptions, Message, Name, OptionReader, ProtoError, Question,
    RecordType, ResponseCode, EDE_OPTION, EDNS_CLIENT_MAC, EDNS_CLIENT_SUBNET, EDNS_COOKIE,
    EDNS_NSID, EDNS_PADDING, EDNS_TCP_KEEPALIVE, RESPONSE_PADDING_BLOCK,
};
use onetdns_resolver::answer::{error_resp, minimize};
use onetdns_runtime::Transport as RtTransport;
use onetdns_security::{Cookie, CookieKeeper};

use crate::{EdnsBuffer, NativeFeatures};

#[derive(Default)]
pub(crate) struct ClientOptions<'a> {
    cookie: Option<&'a [u8]>,
    subnet: Option<&'a [u8]>,
    pub(crate) mac: Option<&'a [u8]>,
    nsid: bool,
    keepalive: bool,
    pub(crate) padding: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// BADCOOKIE says nothing to a client that sent none; TC sends it to TCP.
    NoCookie,
    MalformedCookie,
    WrongCookie,
    OverRate,
}

impl Refusal {
    pub(crate) fn rcode(self) -> ResponseCode {
        match self {
            Refusal::NoCookie => ResponseCode::NoError,
            Refusal::MalformedCookie => ResponseCode::FormErr,
            Refusal::WrongCookie => ResponseCode::BadCookie,
            Refusal::OverRate => ResponseCode::ServFail,
        }
    }
}

impl<'a> ClientOptions<'a> {
    pub(crate) fn read(options: OptionReader<'a>) -> Self {
        let mut read = Self::default();
        for (code, data) in options {
            match code {
                EDNS_COOKIE => _ = read.cookie.get_or_insert(data),
                EDNS_CLIENT_SUBNET => _ = read.subnet.get_or_insert(data),
                EDNS_CLIENT_MAC => _ = read.mac.get_or_insert(data),
                EDNS_NSID => read.nsid = true,
                EDNS_TCP_KEEPALIVE => read.keepalive = true,
                EDNS_PADDING => read.padding = true,
                _ => {}
            }
        }
        read
    }

    /// Leaves out the NSID, so a forged address gets little more than was sent.
    pub(crate) fn refusal(&mut self, f: &NativeFeatures, client: &ClientInfo) -> Option<Refusal> {
        let strict = f.cookies.strict && client.transport == Transport::Do53Udp;
        let wrong = |keeper: &CookieKeeper, cookie| !keeper.issued(cookie, client.source_ip);
        let refusal = match (&f.cookies.keeper, self.cookie.map(Cookie::parse)) {
            (Some(_), None) if strict => Refusal::NoCookie,
            (Some(_), Some(None)) => Refusal::MalformedCookie,
            (Some(keeper), Some(Some(cookie))) if strict && wrong(keeper, &cookie) => {
                Refusal::WrongCookie
            }
            _ if f.admission.limiters.check(client) == RateDecision::Throttle => Refusal::OverRate,
            _ => return None,
        };
        self.nsid = false;
        Some(refusal)
    }

    pub(crate) fn push_replies(
        &self,
        f: &NativeFeatures,
        client: &ClientInfo,
        mut push: impl FnMut(u16, &[&[u8]]),
    ) {
        let kept_open = matches!(client.transport, Transport::Do53Tcp | Transport::DoT);
        if let (true, true, Some(timeout)) = (self.keepalive, kept_open, f.tcp_keepalive_100ms) {
            push(EDNS_TCP_KEEPALIVE, &[&timeout.to_be_bytes()]);
        }
        let cookie = self.cookie.and_then(Cookie::parse);
        if let (Some(cookie), Some(keeper)) = (cookie, &f.cookies.keeper) {
            let server = keeper.server_cookie(cookie.client, client.source_ip);
            push(EDNS_COOKIE, &[cookie.client, &server]);
        }
        if let (true, Some(nsid)) = (self.nsid, &f.nsid) {
            push(EDNS_NSID, &[nsid]);
        }
        // RFC 7871: the option goes back exactly when the query had one.
        let subnet = self.subnet.filter(|_| f.ecs_in_use);
        if let Some((head, address)) = subnet.and_then(echoed_client_subnet) {
            push(EDNS_CLIENT_SUBNET, &[&head, address]);
        }
    }
}

/// RFC 7830 forbids it in cleartext, where it hides nothing and amplifies.
pub(crate) fn response_padding(asked: bool, transport: RtTransport) -> u16 {
    if asked && transport.is_encrypted() {
        RESPONSE_PADDING_BLOCK
    } else {
        0
    }
}

pub(crate) fn parse_request(packet: &[u8], transport: RtTransport) -> Result<Message, ProtoError> {
    let mut request = Message::parse(packet)?;
    if let Some(edns) = &mut request.edns {
        edns.pad_to = response_padding(edns.pad_to > 0, transport);
    }
    Ok(request)
}

/// RFC 7871. SCOPE is 0, since every client gets the same answer.
fn echoed_client_subnet(sent: &[u8]) -> Option<([u8; 4], &[u8])> {
    let (&[f0, f1, source, _], address) = sent.split_first_chunk()?;
    let whole = usize::from(source).div_ceil(8) == address.len();
    whole.then_some(([f0, f1, source, 0], address))
}

/// The same question about `name`, without what only this server should read.
pub(super) fn for_resolver<'r>(request: &'r Message, name: &Name) -> Cow<'r, Message> {
    // Meaningless in a query; left in, they would split the cache key.
    let plain_header = !request.header.recursion_available && request.header.rcode == 0;
    let sections = [&request.answers, &request.authorities, &request.additionals];
    if plain_header
        && request.asked().name == *name
        && sections.iter().all(|section| section.is_empty())
        && request.edns.as_ref().is_none_or(|edns| edns.pad_to == 0)
        && !request.options().any(|(code, _)| is_hop_by_hop(code))
    {
        return Cow::Borrowed(request);
    }
    let mut options = EdnsOptions::default();
    for (code, data) in request.options().filter(|(code, _)| !is_hop_by_hop(*code)) {
        options.push(code, data);
    }
    let mut asked = Message {
        header: request.header.clone(),
        question: Some(Question {
            name: name.clone(),
            ..request.asked().clone()
        }),
        edns: request.edns.as_ref().map(|edns| Edns {
            pad_to: 0,
            options,
            ..*edns
        }),
        ..Message::default()
    };
    asked.header.recursion_available = false;
    asked.header.rcode = 0;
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
        pad_to: request.edns.as_ref().map_or(0, |edns| edns.pad_to),
        ..Edns::default()
    }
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
    if let Some(edns) = &mut edns {
        let reasons = answer.options().filter(|(code, _)| *code == EDE_OPTION);
        for (code, reason) in reasons {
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
