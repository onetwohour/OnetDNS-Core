use std::borrow::Cow;

use crate::server::{
    get_dns_param, Content, DohCacheControl, Media, ALLOWED_METHODS, MAX_DNS_MESSAGE,
    STATUS_BAD_GATEWAY, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED,
    STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use crate::{token_byte, valid_field_value, Fields};

/// RFC 8467. Padding the whole response hides the answer's size.
const RESPONSE_PADDING_BLOCK: usize = 468;

/// RFC 9458: the encapsulation cannot carry an interim response.
const STATUS_EXPECTATION_FAILED: &str = "417";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control<'a> {
    Request {
        method: &'a [u8],
        scheme: &'a [u8],
        authority: &'a [u8],
        path: &'a [u8],
    },
    Response(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<'a> {
    pub control: Control<'a>,
    pub fields: Fields,
    pub content: Cow<'a, [u8]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl<'a> Message<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Malformed> {
        let mut fields = Fields::default();
        let message = Self::decode_each(bytes, |name, value| fields.push(name, value))?;
        Ok(Self { fields, ..message })
    }

    pub fn decode_each(
        bytes: &'a [u8],
        mut each: impl FnMut(&[u8], &[u8]),
    ) -> Result<Self, Malformed> {
        let mut skip = |_: &[u8], _: &[u8]| {};
        let mut reader = Reader::new(bytes);
        let framing = reader.varint()?;
        if framing > 3 {
            return Err(Malformed);
        }
        let known_length = framing < 2;
        let control = if framing % 2 == 0 {
            Control::Request {
                method: reader.prefixed()?,
                scheme: reader.prefixed()?,
                authority: reader.prefixed()?,
                path: reader.prefixed()?,
            }
        } else {
            loop {
                match reader.varint()? {
                    100..=199 => {
                        reader.section(known_length, false, &mut skip)?;
                    }
                    status @ 200..=599 => break Control::Response(status as u16),
                    _ => return Err(Malformed),
                }
            }
        };
        reader.section(known_length, false, &mut each)?;
        let content = reader.content(known_length)?;
        reader.section(known_length, true, &mut skip)?;
        if reader.rest.iter().any(|&byte| byte != 0) {
            return Err(Malformed);
        }
        Ok(Self {
            control,
            fields: Fields::default(),
            content,
        })
    }

    pub fn encode(&self, block: usize, start: impl FnOnce(usize) -> Vec<u8>) -> Vec<u8> {
        let fields = self.fields.iter();
        encode(&self.control, fields, &self.content, block, start)
    }
}

impl Control<'_> {
    fn encoded_len(&self) -> usize {
        match self {
            Control::Request {
                method,
                scheme,
                authority,
                path,
            } => {
                1 + [method, scheme, authority, path]
                    .map(|part| prefixed_len(part.len()))
                    .iter()
                    .sum::<usize>()
            }
            Control::Response(status) => 1 + varint_len(u64::from(*status)),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Control::Request {
                method,
                scheme,
                authority,
                path,
            } => {
                put_varint(out, 0);
                for part in [method, scheme, authority, path] {
                    put_prefixed(out, part);
                }
            }
            Control::Response(status) => {
                put_varint(out, 1);
                put_varint(out, u64::from(*status));
            }
        }
    }
}

fn encode<'f>(
    control: &Control<'_>,
    fields: impl Iterator<Item = (&'f [u8], &'f [u8])> + Clone,
    content: &[u8],
    block: usize,
    start: impl FnOnce(usize) -> Vec<u8>,
) -> Vec<u8> {
    let section = fields
        .clone()
        .map(|(name, value)| prefixed_len(name.len()) + prefixed_len(value.len()))
        .sum::<usize>();
    let len = control.encoded_len() + prefixed_len(section) + prefixed_len(content.len()) + 1;
    let padded = len.next_multiple_of(block);
    let mut out = start(padded);
    let end = out.len() + padded;
    control.encode(&mut out);
    put_varint(&mut out, section as u64);
    for (name, value) in fields {
        put_prefixed(&mut out, name);
        put_prefixed(&mut out, value);
    }
    put_prefixed(&mut out, content);
    put_varint(&mut out, 0);
    out.resize(end, 0);
    out
}

pub fn doh_query(request: &[u8], doh_path: &str) -> Result<Vec<u8>, &'static str> {
    let mut refused = None;
    let mut content_type = None;
    let mut declared = None;
    let decoded = Message::decode_each(request, |name, value| {
        if refused.is_some() {
            return;
        }
        if name.eq_ignore_ascii_case(b"expect") {
            refused = Some(STATUS_EXPECTATION_FAILED);
        } else if name.eq_ignore_ascii_case(b"content-type") {
            if content_type.replace(Media::of(value)).is_some() {
                refused = Some(STATUS_BAD_REQUEST);
            }
        } else if name.eq_ignore_ascii_case(b"content-length") {
            let length = std::str::from_utf8(value)
                .ok()
                .filter(|text| text.bytes().all(|byte| byte.is_ascii_digit()))
                .and_then(|text| text.parse::<usize>().ok());
            if length.is_none_or(|length| *declared.get_or_insert(length) != length) {
                refused = Some(STATUS_BAD_REQUEST);
            }
        }
    });
    let Ok(Message {
        control:
            Control::Request {
                method,
                scheme,
                path,
                ..
            },
        content,
        ..
    }) = decoded
    else {
        return Err(STATUS_BAD_REQUEST);
    };
    if scheme != b"https" {
        return Err(STATUS_BAD_REQUEST);
    }
    if let Some(status) = refused {
        return Err(status);
    }
    let path_only = path.split(|&byte| byte == b'?').next().unwrap_or(b"");
    if path_only != doh_path.as_bytes() && path_only != b"/" {
        return Err("404");
    }
    let carried = Content::of(method, content_type, declared)?;
    carried.check(content.len(), true)?;
    let query = match carried.media {
        None => get_dns_param(path).ok_or(STATUS_BAD_REQUEST)?,
        Some(Media::Dns) => content.into_owned(),
        Some(_) => return Err(STATUS_UNSUPPORTED_MEDIA_TYPE),
    };
    if query.is_empty() {
        return Err(STATUS_BAD_REQUEST);
    }
    Ok(query)
}

pub fn doh_response(
    answer: Result<(&[u8], u32), &'static str>,
    start: impl FnOnce(usize) -> Vec<u8>,
) -> Vec<u8> {
    match answer {
        Ok((wire, max_age)) if wire.len() <= MAX_DNS_MESSAGE => {
            let cache_control = DohCacheControl(max_age).value();
            let fields: [(&[u8], &[u8]); 2] = [
                (b"content-type", b"application/dns-message"),
                (b"cache-control", cache_control.as_str().as_bytes()),
            ];
            encode(
                &Control::Response(200),
                fields.into_iter(),
                wire,
                RESPONSE_PADDING_BLOCK,
                start,
            )
        }
        Ok(_) => status_response(STATUS_BAD_GATEWAY, start),
        Err(status) => status_response(status, start),
    }
}

fn status_response(status: &str, start: impl FnOnce(usize) -> Vec<u8>) -> Vec<u8> {
    // RFC 9110: a 405 lists the accepted methods.
    let allow = (status == STATUS_METHOD_NOT_ALLOWED)
        .then_some((&b"allow"[..], ALLOWED_METHODS.as_bytes()));
    let control = Control::Response(status.parse().unwrap_or(500));
    let fields = allow.into_iter();
    encode(&control, fields, &[], RESPONSE_PADDING_BLOCK, start)
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    /// Checked before slicing, so no length field sizes anything.
    fn take(&mut self, len: u64) -> Result<&'a [u8], Malformed> {
        let len = usize::try_from(len).map_err(|_| Malformed)?;
        if len > self.rest.len() {
            return Err(Malformed);
        }
        let (head, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(head)
    }

    fn varint(&mut self) -> Result<u64, Malformed> {
        let first = *self.rest.first().ok_or(Malformed)?;
        let bytes = self.take(1 << (first >> 6))?;
        Ok(bytes[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |value, &byte| {
                (value << 8) | u64::from(byte)
            }))
    }

    fn prefixed(&mut self) -> Result<&'a [u8], Malformed> {
        let len = self.varint()?;
        self.take(len)
    }

    /// A message may end where a section would start, which stands for an empty one.
    fn section(
        &mut self,
        known_length: bool,
        trailers: bool,
        each: &mut impl FnMut(&[u8], &[u8]),
    ) -> Result<(), Malformed> {
        if self.rest.is_empty() {
            return Ok(());
        }
        let mut regular_seen = false;
        let mut line = |name: &[u8], value: &[u8]| -> Result<(), Malformed> {
            check_line(name, value, trailers, &mut regular_seen)?;
            each(name, value);
            Ok(())
        };
        if known_length {
            let mut section = Reader::new(self.prefixed()?);
            while !section.rest.is_empty() {
                let name = section.prefixed()?;
                line(name, section.prefixed()?)?;
            }
        } else {
            loop {
                let name = self.prefixed()?;
                if name.is_empty() {
                    break;
                }
                line(name, self.prefixed()?)?;
            }
        }
        Ok(())
    }

    fn content(&mut self, known_length: bool) -> Result<Cow<'a, [u8]>, Malformed> {
        if self.rest.is_empty() {
            return Ok(Cow::default());
        }
        if known_length {
            return Ok(Cow::Borrowed(self.prefixed()?));
        }
        let mut content = Vec::new();
        loop {
            let chunk = self.prefixed()?;
            if chunk.is_empty() {
                return Ok(Cow::Owned(content));
            }
            content.extend_from_slice(chunk);
        }
    }
}

fn check_line(
    name: &[u8],
    value: &[u8],
    trailers: bool,
    regular_seen: &mut bool,
) -> Result<(), Malformed> {
    let token = match name.strip_prefix(b":") {
        // Pseudo-fields come before the regular ones and never in trailers.
        Some(_)
            if trailers
                || *regular_seen
                || matches!(
                    name,
                    b":method" | b":scheme" | b":authority" | b":path" | b":status"
                ) =>
        {
            return Err(Malformed);
        }
        Some(pseudo) => pseudo,
        None => {
            *regular_seen = true;
            name
        }
    };
    if token.is_empty() || !token.iter().all(|&byte| token_byte(byte)) || !valid_field_value(value)
    {
        return Err(Malformed);
    }
    Ok(())
}

/// All lengths here are in memory, far below the 2^62 limit.
fn put_varint(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=0x3f => out.push(value as u8),
        0x40..=0x3fff => out.extend_from_slice(&(0x4000 | value as u16).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&(0x8000_0000 | value as u32).to_be_bytes()),
        _ => out.extend_from_slice(&(0xc000_0000_0000_0000 | value).to_be_bytes()),
    }
}

fn varint_len(value: u64) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

fn put_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn prefixed_len(len: usize) -> usize {
    varint_len(len as u64) + len
}

#[cfg(test)]
#[path = "../tests/unit/bhttp.rs"]
mod tests;
