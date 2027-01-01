use std::ops::Range;

use onetdns_core::memory::Body;
use onetdns_http2::media::DNS_MEDIA_TYPE;
use onetdns_http2::server::{Framing, MAX_AGE_VALUE};
use onetdns_http2::{scratch, AppResponse, Line};

use super::frames::{
    encode_frame, frame_header, frame_header_len, is_reserved_http2_frame, FRAME_CANCEL_PUSH,
    FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_MAX_PUSH_ID, FRAME_PUSH_PROMISE, FRAME_SETTINGS,
};
use super::H3Error;
use crate::conn::Role;
use crate::{qpack, varint};

#[derive(Clone, Copy, Default)]
pub(super) struct Message {
    at: At,
    part: Part,
    content: usize,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum At {
    #[default]
    Frame,
    Content(u64),
    Unknown(u64),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Part {
    #[default]
    Head,
    Content,
    Trailers,
}

enum Kind {
    Fields,
    Content,
    Unknown,
}

pub(super) enum Read<'a> {
    Head(&'a [u8]),
    Content(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Broken {
    Connection(H3Error),
    Message,
}

impl From<H3Error> for Broken {
    fn from(error: H3Error) -> Self {
        Broken::Connection(error)
    }
}

/// RFC 9204: a section that does not decode is a connection error.
pub(super) fn decode(section: &[u8], each: impl FnMut(Line<'_>)) -> Result<(), Broken> {
    scratch::lend(|scratch| qpack::decode(section, scratch, each))
        .ok_or(H3Error::DecompressionFailed.into())
}

impl At {
    fn content(len: u64) -> Self {
        match len {
            0 => At::Frame,
            left => At::Content(left),
        }
    }

    fn unknown(len: u64) -> Self {
        match len {
            0 => At::Frame,
            left => At::Unknown(left),
        }
    }
}

impl Message {
    /// Returns how much of `buf` is in use: the content, then what cannot be read yet.
    pub(super) fn read<E: From<Broken>>(
        &mut self,
        buf: &mut [u8],
        role: Role,
        mut each: impl FnMut(Read<'_>) -> Result<bool, E>,
    ) -> Result<usize, E> {
        let mut at = self.content;
        loop {
            let unread = &buf[at..];
            match self.at {
                At::Frame => {
                    let Some((frame_type, len, start)) = frame_header(unread) else {
                        break;
                    };
                    let kind = self.kind(frame_type, role).map_err(Broken::from)?;
                    if let Kind::Fields = kind {
                        let end = usize::try_from(len)
                            .ok()
                            .and_then(|len| len.checked_add(start));
                        let Some(section) = end.and_then(|end| unread.get(start..end)) else {
                            break;
                        };
                        self.fields(section, &mut each)?;
                        at += start + section.len();
                        continue;
                    }
                    self.at = match kind {
                        Kind::Content => At::content(len),
                        _ => At::unknown(len),
                    };
                    at += start;
                }
                At::Content(_) | At::Unknown(_) if unread.is_empty() => break,
                At::Content(left) => {
                    let taken = left.min(unread.len() as u64) as usize;
                    pull(buf, at..at + taken, self.content);
                    at += taken;
                    self.content += taken;
                    self.at = At::content(left - taken as u64);
                    each(Read::Content(self.content))?;
                }
                At::Unknown(left) => {
                    let passed = left.min(unread.len() as u64);
                    at += passed as usize;
                    self.at = At::unknown(left - passed);
                }
            }
        }
        let len = self.content + buf.len() - at;
        pull(buf, at..buf.len(), self.content);
        Ok(len)
    }

    /// RFC 9114: a frame cut short by the stream's end is a connection error.
    pub(super) fn end(self, len: usize) -> Result<(), Broken> {
        if self.at != At::Frame || len != self.content {
            return Err(H3Error::FrameError.into());
        }
        if self.part == Part::Head {
            return Err(Broken::Message);
        }
        Ok(())
    }

    fn kind(self, frame_type: u64, role: Role) -> Result<Kind, H3Error> {
        match (frame_type, self.part) {
            (FRAME_HEADERS, Part::Head | Part::Content) => Ok(Kind::Fields),
            (FRAME_DATA, Part::Content) => Ok(Kind::Content),
            (FRAME_PUSH_PROMISE, _) if role == Role::Client => Err(H3Error::IdError),
            (
                FRAME_HEADERS | FRAME_DATA | FRAME_PUSH_PROMISE | FRAME_SETTINGS
                | FRAME_CANCEL_PUSH | FRAME_GOAWAY | FRAME_MAX_PUSH_ID,
                _,
            ) => Err(H3Error::FrameUnexpected),
            (reserved, _) if is_reserved_http2_frame(reserved) => Err(H3Error::FrameUnexpected),
            _ => Ok(Kind::Unknown),
        }
    }

    fn fields<E: From<Broken>>(
        &mut self,
        section: &[u8],
        each: &mut impl FnMut(Read<'_>) -> Result<bool, E>,
    ) -> Result<(), E> {
        if self.part == Part::Head {
            if each(Read::Head(section))? {
                self.part = Part::Content;
            }
            return Ok(());
        }
        self.part = Part::Trailers;
        let mut valid = true;
        decode(section, |line| valid &= line.kind.may_trail())?;
        valid.then_some(()).ok_or(Broken::Message.into())
    }
}

/// Bytes already in their place stay, or a head that comes in pieces would be moved each time.
fn pull(buf: &mut [u8], from: Range<usize>, to: usize) {
    if from.start > to {
        buf.copy_within(from, to);
    }
}

pub(super) type FieldLine<'a> = (&'a str, &'a str);

/// The length is known only once the section is written, so it is rotated in front.
fn push_headers_frame(out: &mut Vec<u8>, write: impl FnOnce(&mut Vec<u8>)) {
    varint::write(out, FRAME_HEADERS);
    let start = out.len();
    write(out);
    let len = (out.len() - start) as u64;
    varint::write(out, len);
    out[start..].rotate_right(varint::len(len));
}

pub(super) fn encode_message(
    section: usize,
    write: impl FnOnce(&mut Vec<u8>),
    body: &[u8],
) -> Vec<u8> {
    let head = frame_header_len(FRAME_HEADERS, section) + section;
    let frames = head + frame_header_len(FRAME_DATA, body.len()) + body.len();
    let mut message = Vec::with_capacity(frames);
    push_headers_frame(&mut message, write);
    if !body.is_empty() {
        encode_frame(&mut message, FRAME_DATA, body);
    }
    message
}

const ANSWER: [u8; 6] = [
    0,
    0,
    0xc0 | qpack::index_of(":status", "200"),
    0xc0 | qpack::index_of("content-type", DNS_MEDIA_TYPE),
    0x5f,
    qpack::index_of("cache-control", "max-age=0") - 15,
];

struct Encoding;

impl Framing for Encoding {
    type Sent = Option<Vec<u8>>;

    fn answer(self, wire: &[u8], max_age: u32) -> Self::Sent {
        let write = |out: &mut Vec<u8>| {
            out.extend_from_slice(&ANSWER);
            MAX_AGE_VALUE.write(out, max_age);
        };
        let section = ANSWER.len() + MAX_AGE_VALUE.max_len();
        Some(encode_message(section, write, wire))
    }

    fn reply<'f>(
        self,
        status: &'f str,
        fields: impl Iterator<Item = FieldLine<'f>> + Clone,
        body: Body<'_>,
    ) -> Self::Sent {
        let fields = std::iter::once((":status", status)).chain(fields);
        let section = qpack::max_field_section_len(fields.clone());
        let write = |out: &mut Vec<u8>| qpack::encode_field_section(out, fields);
        Some(encode_message(section, write, &body))
    }

    fn reset(self) -> Self::Sent {
        None
    }
}

pub fn encode_response(response: AppResponse<'_>) -> Option<Vec<u8>> {
    response.send(Encoding)
}

#[cfg(test)]
#[path = "../../tests/unit/h3/message.rs"]
mod tests;
