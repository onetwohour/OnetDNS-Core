//! One request or response on a request stream, read under the message rules of RFC 9114: frame
//! order, header fields, and the DNS body.

use onetdns_http2::server::{
    get_dns_param, valid_doh_request_headers, Media, STATUS_BAD_REQUEST,
    STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use onetdns_http2::{
    age_seconds, is_connection_specific_field, valid_header_field, valid_trailer_section, Fields,
};

use super::frames::{
    encode_frame, frame_header_len, is_reserved_http2_frame, parse_frames, Frames,
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS,
};
use super::H3Error;
use crate::conn::Role;
use crate::{qpack, varint};

const MAX_DNS_BODY: usize = 64 * 1024;

/// Checked before the message content, since RFC 9114 makes control-only frames, reserved HTTP/2
/// types, and DATA before HEADERS connection errors. Only a server may send PUSH_PROMISE, and this
/// side's client never allows push.
fn check_message_frames(frames: Frames<'_>, role: Role) -> Result<(), H3Error> {
    let mut headers_seen = false;
    for (frame_type, _) in frames {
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

/// The outcome of reading one request or response.
pub(super) enum Extracted<T> {
    Done(T),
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
    /// The DNS query, then the request target.
    buf: Vec<u8>,
    wire_len: usize,
}

impl H3DnsRequest {
    /// The DNS query.
    pub fn wire(&self) -> &[u8] {
        &self.buf[..self.wire_len]
    }

    /// The request target; the listener reads the DoH path and the client ID from it.
    pub fn path(&self) -> &[u8] {
        &self.buf[self.wire_len..]
    }

    pub fn into_wire(mut self) -> Vec<u8> {
        self.buf.truncate(self.wire_len);
        self.buf
    }

    /// What it holds in data, by capacity.
    pub(super) fn held(&self) -> usize {
        self.buf.capacity()
    }
}

/// The header list in a field section. RFC 9204 makes a section that does not decode a connection
/// error.
fn decoded<'a, T>(dec: &'a mut qpack::Decoder, section: &[u8]) -> Result<&'a Fields, Extracted<T>> {
    dec.decode_field_section(section)
        .ok_or(Extracted::Fatal(H3Error::DecompressionFailed))
}

/// Strict about frame order and header rules: HEADERS before DATA, the request header rules HTTP/2
/// follows too, and a declared length that matches the body. A request is a header section, a
/// body, and at most one trailer section; HEADERS or DATA after the trailers is a connection error
/// under RFC 9114.
///
/// Reading loosely lets implementations disagree about one request, and that disagreement is a way
/// past front-end devices. For the same reason both header sections are decoded whatever the head
/// says, so a section that does not decode closes the connection either way.
pub(super) fn extract_dns_request(
    dec: &mut qpack::Decoder,
    sid: u64,
    buf: &[u8],
) -> Extracted<H3DnsRequest> {
    let Some(frames) = parse_frames(buf) else {
        return Extracted::Fatal(H3Error::FrameError);
    };
    if let Err(error) = check_message_frames(frames.clone(), Role::Server) {
        return Extracted::Fatal(error);
    }
    let mut head_section: Option<&[u8]> = None;
    let mut trailer_section: Option<&[u8]> = None;
    for (t, payload) in frames.clone() {
        match t {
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
    let request = match decoded(dec, head_section) {
        Ok(head) => dns_request(head, sid, frames),
        Err(outcome) => return outcome,
    };
    if let Some(section) = trailer_section {
        match decoded(dec, section) {
            Ok(trailers) if valid_trailer_section(trailers) => {}
            Ok(_) => return Extracted::Bad,
            Err(outcome) => return outcome,
        }
    }
    request
}

/// The DNS query in a request with this head and these frames, or the status to answer it with.
fn dns_request(head: &Fields, stream_id: u64, frames: Frames<'_>) -> Extracted<H3DnsRequest> {
    let body = frames
        .filter(|&(frame_type, _)| frame_type == FRAME_DATA)
        .map(|(_, payload)| payload);
    let body_len = body.clone().map(<[u8]>::len).fold(0, usize::saturating_add);
    if body_len > MAX_DNS_BODY {
        return Extracted::Bad;
    }
    let (method, path, media) = match valid_doh_request_headers(head, body_len) {
        Ok(request) => request,
        Err(STATUS_BAD_REQUEST) => return Extracted::Bad,
        Err(status) => return Extracted::Refused(status.as_bytes()),
    };
    let mut buf = match method {
        b"POST" if media == Some(Media::Dns) => body.fold(
            Vec::with_capacity(body_len + path.len()),
            |mut wire, payload| {
                wire.extend_from_slice(payload);
                wire
            },
        ),
        b"POST" => return Extracted::Refused(STATUS_UNSUPPORTED_MEDIA_TYPE.as_bytes()),
        _ => match get_dns_param(path) {
            Some(mut wire) => {
                wire.reserve_exact(path.len());
                wire
            }
            None => return Extracted::Bad,
        },
    };
    let wire_len = buf.len();
    buf.extend_from_slice(path);
    Extracted::Done(H3DnsRequest {
        stream_id,
        buf,
        wire_len,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H3Response {
    /// Status 200 with application/dns-message, and the seconds an HTTP cache held it (RFC 9111),
    /// 0 when no cache did.
    Dns { body: Vec<u8>, age: u32 },
    /// The status of a final response without a DNS message; the body is dropped. A 200 lands here
    /// too when content-type is not exactly application/dns-message, the body exceeds the DNS
    /// message limit, or the response exceeds the stream buffer limit.
    NotDns(u16),
    /// The server did not process the request, so it may go again: it reset the stream with
    /// H3_REQUEST_REJECTED, or its GOAWAY left the request out.
    Unprocessed,
    /// The stream was reset, and the server may have acted on the request.
    Reset,
}

struct ResponseHead {
    /// 1xx is an interim response before the final one.
    status: u16,
    content_length: Option<usize>,
    /// Exactly one content-type, equal to application/dns-message.
    dns_content_type: bool,
    /// Seconds an HTTP cache held the response; of several Age fields, the largest.
    age: u32,
}

/// Interim and final responses follow the same rules; HTTP/3 has no 101. content-type only decides
/// whether the body is a DNS message: a 404 text/html is still a well-formed HTTP message.
///
/// None when malformed.
fn response_head(fields: &Fields) -> Option<ResponseHead> {
    let mut status: Option<u16> = None;
    let mut content_length: Option<usize> = None;
    let mut content_types = 0usize;
    let mut dns_content_type = false;
    let mut age = 0;
    let mut regular_seen = false;
    for (n, v) in fields.iter() {
        if !valid_header_field(n, v) {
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
        if is_connection_specific_field(n) || n == b"te" {
            return None;
        }
        if n == b"content-length" {
            if content_length.is_some() || v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                return None;
            }
            content_length = Some(std::str::from_utf8(v).ok()?.parse::<usize>().ok()?);
        } else if n == b"content-type" {
            content_types += 1;
            dns_content_type = v.eq_ignore_ascii_case(b"application/dns-message");
        } else if n == b"age" {
            age = age.max(age_seconds(v));
        }
    }
    Some(ResponseHead {
        status: status?,
        content_length,
        dns_content_type: content_types == 1 && dns_content_type,
        age,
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
    frames: &mut Frames<'_>,
) -> Result<Option<ResponseHead>, Extracted<H3Response>> {
    for (t, payload) in frames {
        match t {
            FRAME_HEADERS => {
                let fields = decoded(dec, payload)?;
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
/// final response is a result even without a DNS message. A DNS message is taken in `message`.
pub(super) fn extract_dns_response(
    dec: &mut qpack::Decoder,
    mut message: Vec<u8>,
) -> Extracted<H3Response> {
    let Some(mut frames) = parse_frames(&message) else {
        return Extracted::Fatal(H3Error::FrameError);
    };
    if let Err(error) = check_message_frames(frames.clone(), Role::Client) {
        return Extracted::Fatal(error);
    }
    let head = match read_final_head(dec, &mut frames) {
        Ok(Some(head)) => head,
        Ok(None) => return Extracted::Bad,
        Err(outcome) => return outcome,
    };
    let mut trailer_seen = false;
    let mut body_len = 0;
    for (t, payload) in frames {
        match t {
            FRAME_HEADERS | FRAME_DATA if trailer_seen => {
                return Extracted::Fatal(H3Error::FrameUnexpected)
            }
            FRAME_HEADERS => {
                match decoded(dec, payload) {
                    Ok(trailers) if valid_trailer_section(trailers) => {}
                    Ok(_) => return Extracted::Bad,
                    Err(outcome) => return outcome,
                }
                trailer_seen = true;
            }
            FRAME_DATA => body_len += payload.len(),
            _ => {}
        }
    }
    if head.content_length.is_some_and(|length| length != body_len) {
        return Extracted::Bad;
    }
    if head.status == 200 && head.dns_content_type && body_len <= MAX_DNS_BODY {
        keep_data(&mut message);
        Extracted::Done(H3Response::Dns {
            body: message,
            age: head.age,
        })
    } else {
        Extracted::Done(H3Response::NotDns(head.status))
    }
}

/// Moves the payloads of the DATA frames in a whole message to its front, in order, and drops the
/// rest, so the body needs no buffer of its own.
fn keep_data(message: &mut Vec<u8>) {
    let (mut read, mut kept) = (0, 0);
    loop {
        let mut frames = Frames::new(&message[read..]);
        let Some((frame_type, payload)) = frames.next() else {
            break;
        };
        let end = message.len() - frames.unread();
        let start = end - payload.len();
        if frame_type == FRAME_DATA {
            message.copy_within(start..end, kept);
            kept += end - start;
        }
        read = end;
    }
    message.truncate(kept);
}

/// Looks only at the complete frames received and decodes up to the final response headers, not the
/// body or trailers. Frame layout or header errors are reported as for a complete response.
///
/// None when the final headers have not arrived.
pub(super) fn oversized_response_status(
    dec: &mut qpack::Decoder,
    received: &[u8],
) -> Result<Option<u16>, H3Error> {
    let mut frames = Frames::new(received);
    check_message_frames(frames.clone(), Role::Client)?;
    match read_final_head(dec, &mut frames) {
        Ok(head) => Ok(head.map(|head| head.status)),
        Err(Extracted::Fatal(error)) => Err(error),
        Err(_) => Err(H3Error::Message),
    }
}

/// Appends a HEADERS frame for `headers`. Its length goes before the field section but is known
/// only once the section is written, so it is rotated in front.
fn push_headers_frame(out: &mut Vec<u8>, headers: &[(&[u8], &[u8])]) {
    varint::write(out, FRAME_HEADERS);
    let start = out.len();
    qpack::encode_field_section(out, headers);
    let len = (out.len() - start) as u64;
    varint::write(out, len);
    out[start..].rotate_right(varint::len(len));
}

/// The most bytes the frames before a body of `body_len` bytes take.
fn head_capacity(headers: &[(&[u8], &[u8])], body_len: usize) -> usize {
    let section = qpack::max_field_section_len(headers);
    frame_header_len(FRAME_HEADERS, section) + section + frame_header_len(FRAME_DATA, body_len)
}

/// A request or response: a HEADERS frame for `headers`, then `body` as one DATA frame unless it is
/// empty.
pub(super) fn encode_message(headers: &[(&[u8], &[u8])], body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(head_capacity(headers, body.len()) + body.len());
    push_headers_frame(&mut message, headers);
    if !body.is_empty() {
        encode_frame(&mut message, FRAME_DATA, body);
    }
    message
}

/// Appends what goes before a DoH answer of `dns_len` bytes on its request stream: the response
/// head and the header of the DATA frame the answer fills. The answer follows as it is, and none
/// of it depends on the connection, so a response can be encoded on any thread. `max_age` is the
/// HTTP freshness lifetime; RFC 8484 caps it at the smallest TTL in the answer section, so the
/// caller computes it.
pub fn answer_head(out: &mut Vec<u8>, dns_len: usize, max_age: u32) {
    let cache_control = onetdns_http2::DohCacheControl(max_age).value();
    let headers: [(&[u8], &[u8]); 3] = [
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"cache-control", cache_control.as_str().as_bytes()),
    ];
    push_headers_frame(out, &headers);
    varint::write(out, FRAME_DATA);
    varint::write(out, dns_len as u64);
}

#[cfg(test)]
mod tests;
