use onetdns_http2::line::position;
use onetdns_http2::{Coded, Line, Named};

/// RFC 9204.
static STATIC: [Line<'static>; 99] = [
    Line::known(":authority", ""),
    Line::known(":path", "/"),
    Line::known("age", "0"),
    Line::known("content-disposition", ""),
    Line::known("content-length", "0"),
    Line::known("cookie", ""),
    Line::known("date", ""),
    Line::known("etag", ""),
    Line::known("if-modified-since", ""),
    Line::known("if-none-match", ""),
    Line::known("last-modified", ""),
    Line::known("link", ""),
    Line::known("location", ""),
    Line::known("referer", ""),
    Line::known("set-cookie", ""),
    Line::known(":method", "CONNECT"),
    Line::known(":method", "DELETE"),
    Line::known(":method", "GET"),
    Line::known(":method", "HEAD"),
    Line::known(":method", "OPTIONS"),
    Line::known(":method", "POST"),
    Line::known(":method", "PUT"),
    Line::known(":scheme", "http"),
    Line::known(":scheme", "https"),
    Line::known(":status", "103"),
    Line::known(":status", "200"),
    Line::known(":status", "304"),
    Line::known(":status", "404"),
    Line::known(":status", "503"),
    Line::known("accept", "*/*"),
    Line::known("accept", "application/dns-message"),
    Line::known("accept-encoding", "gzip, deflate, br"),
    Line::known("accept-ranges", "bytes"),
    Line::known("access-control-allow-headers", "cache-control"),
    Line::known("access-control-allow-headers", "content-type"),
    Line::known("access-control-allow-origin", "*"),
    Line::known("cache-control", "max-age=0"),
    Line::known("cache-control", "max-age=2592000"),
    Line::known("cache-control", "max-age=604800"),
    Line::known("cache-control", "no-cache"),
    Line::known("cache-control", "no-store"),
    Line::known("cache-control", "public, max-age=31536000"),
    Line::known("content-encoding", "br"),
    Line::known("content-encoding", "gzip"),
    Line::known("content-type", "application/dns-message"),
    Line::known("content-type", "application/javascript"),
    Line::known("content-type", "application/json"),
    Line::known("content-type", "application/x-www-form-urlencoded"),
    Line::known("content-type", "image/gif"),
    Line::known("content-type", "image/jpeg"),
    Line::known("content-type", "image/png"),
    Line::known("content-type", "text/css"),
    Line::known("content-type", "text/html; charset=utf-8"),
    Line::known("content-type", "text/plain"),
    Line::known("content-type", "text/plain;charset=utf-8"),
    Line::known("range", "bytes=0-"),
    Line::known("strict-transport-security", "max-age=31536000"),
    Line::known(
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    Line::known(
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    Line::known("vary", "accept-encoding"),
    Line::known("vary", "origin"),
    Line::known("x-content-type-options", "nosniff"),
    Line::known("x-xss-protection", "1; mode=block"),
    Line::known(":status", "100"),
    Line::known(":status", "204"),
    Line::known(":status", "206"),
    Line::known(":status", "302"),
    Line::known(":status", "400"),
    Line::known(":status", "403"),
    Line::known(":status", "421"),
    Line::known(":status", "425"),
    Line::known(":status", "500"),
    Line::known("accept-language", ""),
    Line::known("access-control-allow-credentials", "FALSE"),
    Line::known("access-control-allow-credentials", "TRUE"),
    Line::known("access-control-allow-headers", "*"),
    Line::known("access-control-allow-methods", "get"),
    Line::known("access-control-allow-methods", "get, post, options"),
    Line::known("access-control-allow-methods", "options"),
    Line::known("access-control-expose-headers", "content-length"),
    Line::known("access-control-request-headers", "content-type"),
    Line::known("access-control-request-method", "get"),
    Line::known("access-control-request-method", "post"),
    Line::known("alt-svc", "clear"),
    Line::known("authorization", ""),
    Line::known(
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    Line::known("early-data", "1"),
    Line::known("expect-ct", ""),
    Line::known("forwarded", ""),
    Line::known("if-range", ""),
    Line::known("origin", ""),
    Line::known("purpose", "prefetch"),
    Line::known("server", ""),
    Line::known("timing-allow-origin", "*"),
    Line::known("upgrade-insecure-requests", "1"),
    Line::known("user-agent", ""),
    Line::known("x-forwarded-for", ""),
    Line::known("x-frame-options", "deny"),
    Line::known("x-frame-options", "sameorigin"),
];

fn static_line(index: u64) -> Option<Line<'static>> {
    STATIC.get(usize::try_from(index).ok()?).copied()
}

pub(crate) const fn index_of(name: &str, value: &str) -> u8 {
    position(&STATIC, name, value) as u8
}

/// Continuation bytes could otherwise go on for ever.
fn read_int(buf: &[u8], pos: &mut usize, prefix_bits: u32) -> Option<u64> {
    if !(1..=8).contains(&prefix_bits) {
        return None;
    }
    let mask = (1u64 << prefix_bits) - 1;
    let first = *buf.get(*pos)? as u64;
    *pos += 1;
    let mut val = first & mask;
    if val < mask {
        return Some(val);
    }
    let mut m = 0u32;
    loop {
        let b = *buf.get(*pos)? as u64;
        *pos += 1;
        let low = b & 0x7f;
        if m >= 64 || low > (u64::MAX >> m) {
            return None;
        }
        val = val.checked_add(low << m)?;
        if b & 0x80 == 0 {
            break;
        }
        m += 7;
        if m > 62 {
            return None;
        }
    }
    Some(val)
}

/// The bit above the length marks Huffman coding.
fn read_coded<'a>(buf: &'a [u8], pos: &mut usize, prefix_bits: u32) -> Option<Coded<'a>> {
    let huff = buf.get(*pos)? & (1 << prefix_bits) != 0;
    let len = usize::try_from(read_int(buf, pos, prefix_bits)?).ok()?;
    let end = pos.checked_add(len)?;
    let bytes = buf.get(*pos..end)?;
    *pos = end;
    Some(if huff {
        Coded::Huffman(bytes)
    } else {
        Coded::Plain(bytes)
    })
}

fn push_int(out: &mut Vec<u8>, mut val: u64, prefix_bits: u32, flags: u8) {
    let mask = (1u64 << prefix_bits) - 1;
    if val < mask {
        out.push(flags | val as u8);
        return;
    }
    out.push(flags | mask as u8);
    val -= mask;
    while val >= 128 {
        out.push((val as u8 & 0x7f) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn push_string(out: &mut Vec<u8>, s: &[u8]) {
    push_int(out, s.len() as u64, 7, 0x00);
    out.extend_from_slice(s);
}

pub fn decode(section: &[u8], scratch: &mut Vec<u8>, mut each: impl FnMut(Line<'_>)) -> Option<()> {
    let mut pos = 0;
    // RFC 9204 rejects the negative Base that a sign bit would give.
    if read_int(section, &mut pos, 8)? != 0 || section.get(pos)? & 0x80 != 0 {
        return None;
    }
    read_int(section, &mut pos, 7)?;
    while pos < section.len() {
        each(read_line(section, &mut pos, scratch)?);
    }
    Some(())
}

fn read_line<'a>(buf: &'a [u8], pos: &mut usize, scratch: &'a mut Vec<u8>) -> Option<Line<'a>> {
    let first = *buf.get(*pos)?;
    if first & 0xc0 == 0xc0 {
        return static_line(read_int(buf, pos, 6)?);
    }
    let named = if first & 0xd0 == 0x50 {
        Named::known(static_line(read_int(buf, pos, 4)?)?.name, scratch)
    } else if first & 0xe0 == 0x20 {
        Named::coded(read_coded(buf, pos, 3)?, scratch)?
    } else {
        return None;
    };
    named.with(read_coded(buf, pos, 7)?)
}

pub fn encode_field_section<T: AsRef<[u8]>>(
    out: &mut Vec<u8>,
    fields: impl IntoIterator<Item = (T, T)>,
) {
    // Required Insert Count and Base.
    out.extend_from_slice(&[0, 0]);
    for (name, value) in fields {
        let (name, value) = (name.as_ref(), value.as_ref());
        match static_index(name, value) {
            Some((index, true)) => push_int(out, index, 6, 0xc0),
            Some((index, false)) => {
                push_int(out, index, 4, 0x50);
                push_string(out, value);
            }
            None => {
                push_int(out, name.len() as u64, 3, 0x20);
                out.extend_from_slice(name);
                push_string(out, value);
            }
        }
    }
}

pub(crate) fn max_field_section_len<T: AsRef<[u8]>>(
    fields: impl IntoIterator<Item = (T, T)>,
) -> usize {
    fields.into_iter().fold(2, |len, (name, value)| {
        let (name, value) = (name.as_ref().len(), value.as_ref().len());
        len + int_len(name, 3) + name + int_len(value, 7) + value
    })
}

fn static_index(name: &[u8], value: &[u8]) -> Option<(u64, bool)> {
    let mut name_only = None;
    for (index, line) in (0..).zip(&STATIC) {
        if line.name == name {
            if line.value == value {
                return Some((index, true));
            }
            name_only.get_or_insert((index, false));
        }
    }
    name_only
}

fn int_len(val: usize, prefix_bits: u32) -> usize {
    let mask = (1 << prefix_bits) - 1;
    if val < mask {
        return 1;
    }
    let mut rest = val - mask;
    let mut len = 2;
    while rest >= 128 {
        rest >>= 7;
        len += 1;
    }
    len
}

/// Set Dynamic Table Capacity with zero, all a side without a table can take.
const SET_ZERO_CAPACITY: u8 = 0x20;

/// Each is one byte, so any piece of the stream can be checked alone.
pub(crate) fn valid_encoder_instructions(data: &[u8]) -> bool {
    data.iter().all(|&byte| byte == SET_ZERO_CAPACITY)
}

/// Only Stream Cancellation is valid, as this side never refers to the dynamic table.
#[derive(Default)]
pub(crate) struct DecoderInstructions {
    continued: Option<u8>,
}

/// A stream ID has at most 62 bits: a 6-bit prefix and nine 7-bit continuations.
const MAX_CONTINUATION: u8 = 9;

impl DecoderInstructions {
    pub(crate) fn read(&mut self, data: &[u8]) -> Result<(), ()> {
        for &byte in data {
            self.continued = match self.continued {
                // These report table use that never happened.
                None if byte & 0xc0 != 0x40 => return Err(()),
                None if byte & 0x3f == 0x3f => Some(0),
                None => None,
                Some(_) if byte & 0x80 == 0 => None,
                Some(read) if read + 1 < MAX_CONTINUATION => Some(read + 1),
                Some(_) => return Err(()),
            };
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/qpack.rs"]
mod tests;
