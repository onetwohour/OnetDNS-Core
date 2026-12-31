use onetdns_http2::server::{
    get_dns_param, valid_doh_request_headers, Media, MAX_DNS_MESSAGE, STATUS_BAD_REQUEST,
    STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use onetdns_http2::{valid_trailer_field, Fields, ResponseHead};

use super::frames::{
    encode_frame, frame_header_len, is_reserved_http2_frame, parse_frames, Frames,
    FRAME_CANCEL_PUSH, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID,
    FRAME_PUSH_PROMISE, FRAME_SETTINGS,
};
use super::H3Error;
use crate::conn::Role;
use crate::{qpack, varint};

/// RFC 9114: connection errors, so before the content.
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

pub(super) enum Extracted<T> {
    Done(T),
    Bad,
    /// The QPACK state may differ from the peer's now.
    Fatal(H3Error),
    Refused(&'static [u8]),
    Unpaid,
}

#[derive(Debug, Clone)]
pub struct H3DnsRequest {
    pub stream_id: u64,
    buf: Vec<u8>,
    wire_len: usize,
}

impl H3DnsRequest {
    pub fn wire(&self) -> &[u8] {
        &self.buf[..self.wire_len]
    }

    pub fn path(&self) -> &[u8] {
        &self.buf[self.wire_len..]
    }

    pub fn into_wire(mut self) -> Vec<u8> {
        self.buf.truncate(self.wire_len);
        self.buf
    }
}

/// RFC 9204: a section that does not decode is a connection error.
fn decoded<T>(outcome: Option<bool>) -> Result<bool, Extracted<T>> {
    outcome.ok_or(Extracted::Fatal(H3Error::DecompressionFailed))
}

/// A front end that reads one request another way could be bypassed.
pub(super) fn extract_dns_request(
    head: &mut Fields,
    limit: usize,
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
    let kept = qpack::decode(head_section, head, |fields| {
        fields.retained_bytes() <= limit
    });
    let request = match decoded(kept) {
        Ok(true) => dns_request(head, sid, frames),
        Ok(false) => Extracted::Unpaid,
        Err(outcome) => return outcome,
    };
    if let Some(section) = trailer_section {
        match decoded(qpack::decode_each(section, head, valid_trailer_field)) {
            Ok(true) => {}
            Ok(false) => return Extracted::Bad,
            Err(outcome) => return outcome,
        }
    }
    request
}

fn dns_request(head: &Fields, stream_id: u64, frames: Frames<'_>) -> Extracted<H3DnsRequest> {
    let body = frames
        .filter(|&(frame_type, _)| frame_type == FRAME_DATA)
        .map(|(_, payload)| payload);
    let body_len = body.clone().map(<[u8]>::len).fold(0, usize::saturating_add);
    let (path, media) = match valid_doh_request_headers(head, body_len) {
        Ok(request) => request,
        Err(STATUS_BAD_REQUEST) => return Extracted::Bad,
        Err(status) => return Extracted::Refused(status.as_bytes()),
    };
    let mut buf = match media {
        Some(Media::Dns) => body.fold(
            Vec::with_capacity(body_len + path.len()),
            |mut wire, payload| {
                wire.extend_from_slice(payload);
                wire
            },
        ),
        Some(_) => return Extracted::Refused(STATUS_UNSUPPORTED_MEDIA_TYPE.as_bytes()),
        None => match get_dns_param(path) {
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
    /// `age` is RFC 9111's.
    Dns {
        body: Vec<u8>,
        age: u32,
    },
    /// A 200 without a DNS message is one too.
    NotDns(u16),
    Unprocessed,
    Reset,
    NoRoom,
}

/// HTTP/3 has no 101. Which HEADERS is final shows only once it is decoded.
fn read_final_head(
    scratch: &mut Fields,
    frames: &mut Frames<'_>,
) -> Result<Option<(u16, ResponseHead)>, Extracted<H3Response>> {
    for (t, payload) in frames {
        match t {
            FRAME_HEADERS => {
                let mut head = ResponseHead::new(Some("application/dns-message"));
                let valid = decoded(qpack::decode_each(payload, scratch, |name, value| {
                    head.field(name, value)
                }))?;
                match head.status() {
                    Some(status) if valid && status >= 200 => return Ok(Some((status, head))),
                    Some(_) if valid => {}
                    _ => return Err(Extracted::Bad),
                }
            }
            FRAME_DATA => return Err(Extracted::Bad),
            _ => {}
        }
    }
    Ok(None)
}

pub(super) fn extract_dns_response(
    scratch: &mut Fields,
    mut message: Vec<u8>,
) -> Extracted<H3Response> {
    let Some(mut frames) = parse_frames(&message) else {
        return Extracted::Fatal(H3Error::FrameError);
    };
    if let Err(error) = check_message_frames(frames.clone(), Role::Client) {
        return Extracted::Fatal(error);
    }
    let (status, head) = match read_final_head(scratch, &mut frames) {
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
                match decoded(qpack::decode_each(payload, scratch, valid_trailer_field)) {
                    Ok(true) => {}
                    Ok(false) => return Extracted::Bad,
                    Err(outcome) => return outcome,
                }
                trailer_seen = true;
            }
            FRAME_DATA => body_len += payload.len(),
            _ => {}
        }
    }
    if head.length().is_some_and(|length| length != body_len) {
        return Extracted::Bad;
    }
    if status == 200 && head.typed() && body_len <= MAX_DNS_MESSAGE {
        keep_data(&mut message);
        Extracted::Done(H3Response::Dns {
            body: message,
            age: head.age(),
        })
    } else {
        Extracted::Done(H3Response::NotDns(status))
    }
}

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

/// The length is known only once the section is written, so it is rotated in front.
fn push_headers_frame(out: &mut Vec<u8>, headers: &[(&[u8], &[u8])]) {
    varint::write(out, FRAME_HEADERS);
    let start = out.len();
    qpack::encode_field_section(out, headers);
    let len = (out.len() - start) as u64;
    varint::write(out, len);
    out[start..].rotate_right(varint::len(len));
}

fn head_capacity(headers: &[(&[u8], &[u8])], body_len: usize) -> usize {
    let section = qpack::max_field_section_len(headers);
    frame_header_len(FRAME_HEADERS, section) + section + frame_header_len(FRAME_DATA, body_len)
}

pub(super) fn encode_message(headers: &[(&[u8], &[u8])], body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(head_capacity(headers, body.len()) + body.len());
    push_headers_frame(&mut message, headers);
    if !body.is_empty() {
        encode_frame(&mut message, FRAME_DATA, body);
    }
    message
}

/// RFC 8484: `max_age` is at most the lowest TTL.
pub fn answer(dns: &[u8], max_age: u32) -> Vec<u8> {
    let cache_control = onetdns_http2::DohCacheControl(max_age).value();
    let headers: [(&[u8], &[u8]); 3] = [
        (b":status", b"200"),
        (b"content-type", b"application/dns-message"),
        (b"cache-control", cache_control.as_str().as_bytes()),
    ];
    encode_message(&headers, dns)
}

#[cfg(test)]
#[path = "../../tests/unit/h3/message.rs"]
mod tests;
