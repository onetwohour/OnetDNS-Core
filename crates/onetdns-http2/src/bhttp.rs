//! Binary HTTP messages (RFC 9292), the plaintext of Oblivious HTTP, and the DoH requests and
//! responses an Oblivious HTTP gateway carries in them. Decoding takes both framings and rejects
//! whatever RFC 9292 calls invalid; encoding writes the known-length framing.

use crate::server::{
    get_dns_param, DohAnswer, DohCacheControl, Media, ALLOWED_METHODS, MAX_DNS_MESSAGE,
    STATUS_BAD_GATEWAY, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED,
    STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use crate::{token_byte, valid_field_value, Fields};

/// RFC 8467's block for DNS responses. Padding the whole response to it hides the answer's size
/// from anyone who sees only the encapsulated response.
const RESPONSE_PADDING_BLOCK: usize = 468;

/// RFC 9458 requires an error for a 100-continue expectation; the encapsulation cannot carry an
/// interim response.
const STATUS_EXPECTATION_FAILED: &str = "417";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    Request {
        method: Vec<u8>,
        scheme: Vec<u8>,
        /// Empty when the request had none.
        authority: Vec<u8>,
        path: Vec<u8>,
    },
    /// The final status. Informational responses before it are checked and dropped.
    Response(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub control: Control,
    /// The header section, names in the case they were sent. Trailers are checked and dropped:
    /// DoH has no use for them.
    pub fields: Fields,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl Message {
    pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
        let mut fields = Fields::default();
        let message = Self::decode_each(bytes, |name, value| fields.push(name, value))?;
        Ok(Self { fields, ..message })
    }

    /// Decodes `bytes`, handing the header fields to `each` instead of keeping them.
    pub fn decode_each(
        bytes: &[u8],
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
                method: reader.prefixed()?.to_vec(),
                scheme: reader.prefixed()?.to_vec(),
                authority: reader.prefixed()?.to_vec(),
                path: reader.prefixed()?.to_vec(),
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

    /// Known-length framing with an empty trailer section, padded with zeros to a multiple of
    /// `block` bytes.
    pub fn encode(&self, block: usize) -> Vec<u8> {
        encode(&self.control, self.fields.iter(), &self.content, block)
    }
}

impl Control {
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

/// See [`Message::encode`]. Writes into one buffer of the padded length.
fn encode<'f>(
    control: &Control,
    fields: impl Iterator<Item = (&'f [u8], &'f [u8])> + Clone,
    content: &[u8],
    block: usize,
) -> Vec<u8> {
    let section = fields
        .clone()
        .map(|(name, value)| prefixed_len(name.len()) + prefixed_len(value.len()))
        .sum::<usize>();
    let len = control.encoded_len() + prefixed_len(section) + prefixed_len(content.len()) + 1;
    let padded = len.next_multiple_of(block);
    let mut out = Vec::with_capacity(padded);
    control.encode(&mut out);
    put_varint(&mut out, section as u64);
    for (name, value) in fields {
        put_prefixed(&mut out, name);
        put_prefixed(&mut out, value);
    }
    put_prefixed(&mut out, content);
    put_varint(&mut out, 0);
    out.resize(padded, 0);
    out
}

/// The DNS query a Binary HTTP request for DoH at `doh_path` or `/` carries, read as the DoH listener
/// reads one. `Err` is the status to answer with. The authority is not checked: the gateway only
/// ever answers for this server's own DoH path.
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
    if declared.is_some_and(|length| length != content.len()) {
        return Err(STATUS_BAD_REQUEST);
    }
    let path_only = path.split(|&byte| byte == b'?').next().unwrap_or(b"");
    if path_only != doh_path.as_bytes() && path_only != b"/" {
        return Err("404");
    }
    let query = match method.as_slice() {
        b"POST" if content_type != Some(Media::Dns) => return Err(STATUS_UNSUPPORTED_MEDIA_TYPE),
        b"POST" => content,
        b"GET" if !content.is_empty() => return Err(STATUS_BAD_REQUEST),
        b"GET" => get_dns_param(&path).ok_or(STATUS_BAD_REQUEST)?,
        _ => return Err(STATUS_METHOD_NOT_ALLOWED),
    };
    if query.is_empty() {
        return Err(STATUS_BAD_REQUEST);
    }
    Ok(query)
}

/// The Binary HTTP response carrying a DoH answer, or a status in its place, padded to a multiple
/// of RFC 8467's response block.
pub fn doh_response(answer: Result<DohAnswer, &'static str>) -> Vec<u8> {
    match answer {
        Ok(answer) if answer.body.len() <= MAX_DNS_MESSAGE => {
            let cache_control = DohCacheControl(answer.max_age).value();
            let fields: [(&[u8], &[u8]); 2] = [
                (b"content-type", b"application/dns-message"),
                (b"cache-control", cache_control.as_str().as_bytes()),
            ];
            encode(
                &Control::Response(200),
                fields.into_iter(),
                &answer.body,
                RESPONSE_PADDING_BLOCK,
            )
        }
        // An answer that cannot be sent is a server problem, as on the DoH path.
        Ok(_) => status_response(STATUS_BAD_GATEWAY),
        Err(status) => status_response(status),
    }
}

fn status_response(status: &str) -> Vec<u8> {
    // A 405 must list the accepted methods, or the client cannot know what to retry with.
    let allow = (status == STATUS_METHOD_NOT_ALLOWED)
        .then_some((&b"allow"[..], ALLOWED_METHODS.as_bytes()));
    let control = Control::Response(status.parse().unwrap_or(500));
    encode(&control, allow.into_iter(), &[], RESPONSE_PADDING_BLOCK)
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(rest: &'a [u8]) -> Self {
        Self { rest }
    }

    /// Checks the length against what is left before slicing, so no length field sizes anything.
    fn take(&mut self, len: u64) -> Result<&'a [u8], Malformed> {
        let len = usize::try_from(len).map_err(|_| Malformed)?;
        if len > self.rest.len() {
            return Err(Malformed);
        }
        let (head, rest) = self.rest.split_at(len);
        self.rest = rest;
        Ok(head)
    }

    /// A QUIC variable-length integer.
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

    /// A field section. A message may end where a section would start, which stands for an empty
    /// one; ending anywhere inside a section is invalid.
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

    fn content(&mut self, known_length: bool) -> Result<Vec<u8>, Malformed> {
        if self.rest.is_empty() {
            return Ok(Vec::new());
        }
        if known_length {
            return Ok(self.prefixed()?.to_vec());
        }
        let mut content = Vec::new();
        loop {
            let chunk = self.prefixed()?;
            if chunk.is_empty() {
                return Ok(content);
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
        // Control data carries these five. Other pseudo-fields come before the regular ones and
        // never in trailers.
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

/// Callers pass in-memory lengths and status codes, all far below the 2^62 limit.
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

/// What [`put_prefixed`] writes for `len` bytes.
fn prefixed_len(len: usize) -> usize {
    varint_len(len as u64) + len
}

#[cfg(test)]
#[path = "../tests/unit/bhttp.rs"]
mod tests;
