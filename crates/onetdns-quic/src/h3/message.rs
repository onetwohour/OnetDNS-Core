//! One request or response on a request stream, read under the message rules of RFC 9114: frame
//! order, header fields, and the DNS body.

use onetdns_http2::server::get_dns_param;
use onetdns_http2::valid_header_field;

use super::frames::{
    drain_complete_frames, is_reserved_http2_frame, parse_frames, FRAME_CANCEL_PUSH, FRAME_DATA,
    FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID, FRAME_PUSH_PROMISE, FRAME_SETTINGS,
};
use super::H3Error;
use crate::conn::Role;
use crate::qpack;

const MAX_DNS_BODY: usize = 64 * 1024;

/// Checked before the message content, since RFC 9114 makes control-only frames, reserved HTTP/2
/// types, and DATA before HEADERS connection errors. Only a server may send PUSH_PROMISE, and this
/// side's client never allows push.
fn check_message_frames(frames: &[(u64, Vec<u8>)], role: Role) -> Result<(), H3Error> {
    let mut headers_seen = false;
    for &(frame_type, _) in frames {
        match frame_type {
            FRAME_SETTINGS | FRAME_CANCEL_PUSH | FRAME_GOAWAY | FRAME_MAX_PUSH_ID => {
                return Err(H3Error::FrameUnexpected)
            }
            FRAME_PUSH_PROMISE if role == Role::Client => return Err(H3Error::IdError),
            FRAME_PUSH_PROMISE => return Err(H3Error::FrameUnexpected),
            FRAME_DATA if !headers_seen => return Err(H3Error::FrameUnexpected),
            FRAME_HEADERS => headers_seen = true,
            t if is_reserved_http2_frame(t) => return Err(H3Error::FrameUnexpected),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// So tests can pin how often a message is read.
    pub(super) static MESSAGES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Tells data still arriving from malformed data.
pub(super) enum Extracted<T> {
    Done(T),
    /// Waits for the QPACK table to reach this insert count.
    Blocked(u64),
    /// Rejects that message only.
    Bad,
    /// Frame layout or header compression broke a rule that RFC 9114 or RFC 9204 makes a connection
    /// error. The QPACK state may now differ from the peer's, so later messages on the connection
    /// cannot be trusted.
    Fatal(H3Error),
    /// Valid, but not accepted by this resource; the status code says why. Folding everything into
    /// 400 would not tell the client whether to fix its headers or change the method.
    Refused(&'static [u8]),
}

#[derive(Debug, Clone)]
pub struct H3DnsRequest {
    pub stream_id: u64,
    /// The DNS query.
    pub wire: Vec<u8>,
    /// The request target; the listener reads the DoH path and the client ID from it.
    pub path: Vec<u8>,
}

/// TE is allowed only in request headers with the value trailers; the caller checks it.
fn is_connection_specific_field(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding" | b"upgrade"
    )
}

/// Pseudo-headers and connection-specific fields cannot appear in trailers, and TE is allowed only
/// in request headers. Trailer values are not used to read the DNS message.
fn valid_trailer_section(fields: &[(Vec<u8>, Vec<u8>)]) -> bool {
    fields.iter().all(|(name, value)| {
        valid_header_field(name, value)
            && !name.starts_with(b":")
            && !is_connection_specific_field(name)
            && name != b"te"
    })
}

fn decoded<T>(result: qpack::DecodeResult) -> Result<Vec<(Vec<u8>, Vec<u8>)>, Extracted<T>> {
    match result {
        qpack::DecodeResult::Done(fields) => Ok(fields),
        qpack::DecodeResult::Blocked(count) => Err(Extracted::Blocked(count)),
        qpack::DecodeResult::Error => Err(Extracted::Fatal(H3Error::DecompressionFailed)),
    }
}

/// The insert count the QPACK table must reach before every header section in `frames` can be
/// decoded; None when all can be decoded now.
fn waits_for(dec: &qpack::Decoder, frames: &[(u64, Vec<u8>)]) -> Option<u64> {
    frames
        .iter()
        .filter(|(frame_type, _)| *frame_type == FRAME_HEADERS)
        .filter_map(|(_, section)| dec.waits_for(section))
        .max()
}

/// Strict about frame order and header rules: HEADERS before DATA, no duplicate pseudo-headers, and
/// a declared length that matches the body. A request is a header section, a body, and at most one
/// trailer section; HEADERS or DATA after the trailers is a connection error under RFC 9114.
///
/// Reading loosely lets implementations disagree about one request, and that disagreement is a way
/// past front-end devices.
///
/// Both header sections are decoded before their content is checked. A bad request leaves the
/// connection open, so a section dropped undecoded would never be acknowledged to the peer's
/// encoder.
#[expect(clippy::too_many_lines)]
pub(super) fn extract_dns_request(
    dec: &mut qpack::Decoder,
    sid: u64,
    buf: &[u8],
) -> Extracted<H3DnsRequest> {
    #[cfg(test)]
    MESSAGES_READ.with(|reads| reads.set(reads.get() + 1));
    let Some(frames) = parse_frames(buf) else {
        return Extracted::Fatal(H3Error::FrameError);
    };
    if let Err(error) = check_message_frames(&frames, Role::Server) {
        return Extracted::Fatal(error);
    }
    let mut head_section: Option<&[u8]> = None;
    let mut trailer_section: Option<&[u8]> = None;
    for (t, payload) in &frames {
        match *t {
            FRAME_HEADERS | FRAME_DATA if trailer_section.is_some() => {
                return Extracted::Fatal(H3Error::FrameUnexpected)
            }
            FRAME_HEADERS if head_section.is_none() => head_section = Some(payload),
            FRAME_HEADERS => trailer_section = Some(payload),
            _ => {}
        }
    }
    let Some(head_section) = head_section else {
        return Extracted::Bad;
    };
    if let Some(count) = waits_for(dec, &frames) {
        return Extracted::Blocked(count);
    }
    let head = match decoded(dec.decode_field_section(sid, head_section)) {
        Ok(fields) => fields,
        Err(outcome) => return outcome,
    };
    if let Some(section) = trailer_section {
        match decoded(dec.decode_field_section(sid, section)) {
            Ok(fields) if valid_trailer_section(&fields) => {}
            Ok(_) => return Extracted::Bad,
            Err(outcome) => return outcome,
        }
    }

    let mut method: Option<Vec<u8>> = None;
    let mut scheme: Option<Vec<u8>> = None;
    let mut authority: Option<Vec<u8>> = None;
    let mut host: Option<Vec<u8>> = None;
    let mut path: Option<Vec<u8>> = None;
    let mut content_length: Option<usize> = None;
    let mut content_type: Option<bool> = None;
    let mut regular_seen = false;
    for (n, v) in head {
        if !valid_header_field(&n, &v) {
            return Extracted::Bad;
        }
        if n.starts_with(b":") {
            if regular_seen {
                return Extracted::Bad;
            }
            let target = match n.as_slice() {
                b":method" => &mut method,
                b":scheme" => &mut scheme,
                b":authority" => &mut authority,
                b":path" => &mut path,
                _ => return Extracted::Bad,
            };
            if target.replace(v).is_some() {
                return Extracted::Bad;
            }
            continue;
        }
        regular_seen = true;
        if is_connection_specific_field(&n) {
            return Extracted::Bad;
        }
        if n == b"content-length" {
            if content_length.is_some() || v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                return Extracted::Bad;
            }
            let Ok(s) = std::str::from_utf8(&v) else {
                return Extracted::Bad;
            };
            let Ok(length) = s.parse::<usize>() else {
                return Extracted::Bad;
            };
            if length > MAX_DNS_BODY {
                return Extracted::Bad;
            }
            content_length = Some(length);
        } else if n == b"content-type" {
            // A different content type and a repeated header mean different things. A repeated
            // header is a request smuggling path, so it stays 400; a different type gets 415 so the
            // client can fix it.
            let is_dns = v.eq_ignore_ascii_case(b"application/dns-message");
            if content_type.replace(is_dns).is_some() {
                return Extracted::Bad;
            }
        } else if n == b"host" {
            if host.replace(v).is_some() {
                return Extracted::Bad;
            }
        } else if n == b"te" && v != b"trailers" {
            return Extracted::Bad;
        }
    }
    let mut body = Vec::new();
    for (t, payload) in &frames {
        if *t == FRAME_DATA {
            if body.len().saturating_add(payload.len()) > MAX_DNS_BODY {
                return Extracted::Bad;
            }
            body.extend_from_slice(payload);
        }
    }
    let Some(path) = path else {
        return Extracted::Bad;
    };
    let Some(authority) = authority.as_deref() else {
        return Extracted::Bad;
    };
    if scheme.as_deref() != Some(b"https")
        || authority.is_empty()
        || host.as_deref().is_some_and(|host| host != authority)
    {
        return Extracted::Bad;
    }
    match method.as_deref() {
        Some(b"POST") => {
            if content_type != Some(true) {
                return Extracted::Refused(b"415");
            }
            if content_length.is_some_and(|length| length != body.len()) {
                return Extracted::Bad;
            }
            Extracted::Done(H3DnsRequest {
                stream_id: sid,
                wire: body,
                path,
            })
        }
        Some(b"GET") => {
            if !body.is_empty() || content_length.is_some_and(|length| length != 0) {
                return Extracted::Bad;
            }
            match get_dns_param(&path) {
                Some(wire) if wire.len() <= MAX_DNS_BODY => Extracted::Done(H3DnsRequest {
                    stream_id: sid,
                    wire,
                    path,
                }),
                _ => Extracted::Bad,
            }
        }
        _ => Extracted::Refused(b"405"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H3Response {
    /// Status 200 with application/dns-message.
    Dns(Vec<u8>),
    /// The status of a final response without a DNS message; the body is dropped. A 200 lands here
    /// too when content-type is not exactly application/dns-message, the body exceeds the DNS
    /// message limit, or the response exceeds the stream buffer limit.
    NotDns(u16),
    /// The stream was reset, or the server's GOAWAY said it will not process the request.
    Unanswered,
}

impl H3Response {
    /// Counted toward the connection buffer limit.
    pub(super) fn held_bytes(&self) -> usize {
        match self {
            H3Response::Dns(body) => body.len(),
            H3Response::NotDns(_) | H3Response::Unanswered => 0,
        }
    }
}

struct ResponseHead {
    /// 1xx is an interim response before the final one.
    status: u16,
    content_length: Option<usize>,
    /// Exactly one content-type, equal to application/dns-message.
    dns_content_type: bool,
}

/// Interim and final responses follow the same rules; HTTP/3 has no 101. content-type only decides
/// whether the body is a DNS message: a 404 text/html is still a well-formed HTTP message.
///
/// None when malformed.
fn response_head(fields: Vec<(Vec<u8>, Vec<u8>)>) -> Option<ResponseHead> {
    let mut status: Option<u16> = None;
    let mut content_length: Option<usize> = None;
    let mut content_types = 0usize;
    let mut dns_content_type = false;
    let mut regular_seen = false;
    for (n, v) in fields {
        if !valid_header_field(&n, &v) {
            return None;
        }
        if n.starts_with(b":") {
            if regular_seen || n != b":status" || status.is_some() {
                return None;
            }
            if v.len() != 3 || !v.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let parsed =
                ((v[0] - b'0') as u16) * 100 + ((v[1] - b'0') as u16) * 10 + (v[2] - b'0') as u16;
            if !(100..=599).contains(&parsed) || parsed == 101 {
                return None;
            }
            status = Some(parsed);
            continue;
        }
        regular_seen = true;
        if is_connection_specific_field(&n) || n == b"te" {
            return None;
        }
        if n == b"content-length" {
            if content_length.is_some() || v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                return None;
            }
            content_length = Some(std::str::from_utf8(&v).ok()?.parse::<usize>().ok()?);
        } else if n == b"content-type" {
            content_types += 1;
            dns_content_type = v.eq_ignore_ascii_case(b"application/dns-message");
        }
    }
    Some(ResponseHead {
        status: status?,
        content_length,
        dns_content_type: content_types == 1 && dns_content_type,
    })
}

/// A response is any number of 1xx interim responses, then the final one. Which HEADERS is which
/// shows only after decoding, so they are decoded in order. Interim responses have no body, so DATA
/// before the final response is malformed; DATA before any HEADERS is caught earlier by the frame
/// layout check. Frames after the final response stay in `frames`.
///
/// None when there is no final response.
fn read_final_head(
    dec: &mut qpack::Decoder,
    sid: u64,
    frames: &mut impl Iterator<Item = (u64, Vec<u8>)>,
) -> Result<Option<ResponseHead>, Extracted<H3Response>> {
    for (t, payload) in frames {
        match t {
            FRAME_HEADERS => {
                let fields = decoded(dec.decode_field_section(sid, &payload))?;
                let head = response_head(fields).ok_or(Extracted::Bad)?;
                if head.status >= 200 {
                    return Ok(Some(head));
                }
            }
            FRAME_DATA => return Err(Extracted::Bad),
            _ => {}
        }
    }
    Ok(None)
}

/// Same strictness as requests: frame order, duplicate status, and length match. A response is
/// interim responses, the final response, the body, and at most one trailer section. A well-formed
/// final response is a result even without a DNS message.
///
/// If any section must wait for the table, none is decoded: decoding some and retrying after the
/// wait would acknowledge them twice.
pub(super) fn extract_dns_response(
    dec: &mut qpack::Decoder,
    sid: u64,
    buf: &[u8],
) -> Extracted<H3Response> {
    #[cfg(test)]
    MESSAGES_READ.with(|reads| reads.set(reads.get() + 1));
    let Some(frames) = parse_frames(buf) else {
        return Extracted::Fatal(H3Error::FrameError);
    };
    if let Err(error) = check_message_frames(&frames, Role::Client) {
        return Extracted::Fatal(error);
    }
    if let Some(count) = waits_for(dec, &frames) {
        return Extracted::Blocked(count);
    }
    let mut frames = frames.into_iter();
    let head = match read_final_head(dec, sid, &mut frames) {
        Ok(Some(head)) => head,
        Ok(None) => return Extracted::Bad,
        Err(outcome) => return outcome,
    };
    let mut trailer_seen = false;
    let mut body = Vec::new();
    for (t, payload) in frames {
        match t {
            FRAME_HEADERS | FRAME_DATA if trailer_seen => {
                return Extracted::Fatal(H3Error::FrameUnexpected)
            }
            FRAME_HEADERS => {
                let fields = match decoded(dec.decode_field_section(sid, &payload)) {
                    Ok(fields) => fields,
                    Err(outcome) => return outcome,
                };
                if !valid_trailer_section(&fields) {
                    return Extracted::Bad;
                }
                trailer_seen = true;
            }
            FRAME_DATA => body.extend_from_slice(&payload),
            _ => {}
        }
    }
    if head
        .content_length
        .is_some_and(|length| length != body.len())
    {
        return Extracted::Bad;
    }
    if head.status == 200 && head.dns_content_type && body.len() <= MAX_DNS_BODY {
        Extracted::Done(H3Response::Dns(body))
    } else {
        Extracted::Done(H3Response::NotDns(head.status))
    }
}

/// Looks only at the complete frames received and decodes up to the final response headers, not the
/// body or trailers. Frame layout or header errors are reported as for a complete response.
///
/// None when the final headers have not arrived or wait on the table.
pub(super) fn oversized_response_status(
    dec: &mut qpack::Decoder,
    sid: u64,
    mut received: Vec<u8>,
) -> Result<Option<u16>, H3Error> {
    let frames = drain_complete_frames(&mut received);
    check_message_frames(&frames, Role::Client)?;
    match read_final_head(dec, sid, &mut frames.into_iter()) {
        Ok(head) => Ok(head.map(|head| head.status)),
        Err(Extracted::Blocked(_)) => Ok(None),
        Err(Extracted::Fatal(error)) => Err(error),
        Err(_) => Err(H3Error::Message),
    }
}

#[cfg(test)]
mod tests;
