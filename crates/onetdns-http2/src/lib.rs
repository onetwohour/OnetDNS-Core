//! HTTP/2 for DoH, Oblivious DoH and the DoH Oblivious HTTP gateway only, not a general HTTP/2
//! stack. Only what they use is implemented: the client sends POST with application/dns-message or
//! application/oblivious-dns-message, and GET only for ODoH target configs. Neither side handles
//! server push or priority. A listener shared with a web server forwards other requests to it as
//! HTTP/1.1 (`server::Web`).

pub mod bhttp;
pub mod client;
pub mod fields;
pub mod frame;
pub mod hpack;
pub mod huffman;
pub mod server;
pub(crate) mod table;
pub(crate) mod wire;

#[cfg(test)]
#[global_allocator]
static ALLOCATOR: onetdns_core::test_alloc::Counting = onetdns_core::test_alloc::Counting;

pub use client::{H2Client, H2Connection, H2Response, ObliviousMedia};
pub use fields::Fields;
pub use server::{
    serve_doh, serve_doh_h1, serve_doh_h1_with_deadline_reset, serve_doh_with_deadline_reset,
    serve_shared_h1_with_deadline_reset, serve_shared_with_deadline_reset, DohAnswer,
    DohCacheControl, GatewayReply, Oblivious, ObliviousHttp, ObliviousReply, Refusal, Web,
    MAX_ODOH_MESSAGE, ODOH_CONFIGS_PATH, ODOH_MEDIA_TYPE, OHTTP_GATEWAY_PATH,
    OHTTP_KEYS_MEDIA_TYPE, OHTTP_REQUEST_MEDIA_TYPE, OHTTP_RESPONSE_MEDIA_TYPE,
};

/// Whether a header field follows the HTTP/2 rules: a lowercase name of token characters, and a
/// value without NUL, CR, LF, or leading or trailing whitespace. This is the header injection
/// defense: a CR or LF in a value could create headers or split the response. A pseudo-header may
/// start with `:`, but no other `:` may appear in the name.
pub fn valid_header_field(name: &[u8], value: &[u8]) -> bool {
    let token = name.strip_prefix(b":").unwrap_or(name);
    if token.is_empty()
        || !token
            .iter()
            .all(|&byte| !byte.is_ascii_uppercase() && token_byte(byte))
    {
        return false;
    }
    if name != token && name[1..].contains(&b':') {
        return false;
    }
    valid_field_value(value)
}

/// A tchar of RFC 9110, either case.
pub(crate) fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Fields that apply to one connection, which HTTP/2 and HTTP/3 messages may not carry. TE is one
/// too, except in request headers with the value trailers.
pub fn is_connection_specific_field(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding" | b"upgrade"
    )
}

/// The seconds an Age field value says an HTTP cache held a response (RFC 9111). A value too large
/// to hold counts as the largest, and a malformed one as absent, which is 0.
pub fn age_seconds(value: &[u8]) -> u32 {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    value.iter().fold(0u32, |secs, digit| {
        secs.saturating_mul(10)
            .saturating_add(u32::from(digit - b'0'))
    })
}

/// Trailers may not carry pseudo-headers, connection-specific fields, or TE. Their values are never
/// used to read a DNS message.
pub fn valid_trailer_field(name: &[u8], value: &[u8]) -> bool {
    valid_header_field(name, value)
        && !name.starts_with(b":")
        && !is_connection_specific_field(name)
        && name != b"te"
}

/// A response head read a field at a time, by the rules HTTP/2 and HTTP/3 share: `:status` once
/// and before every other field, no connection-specific field or TE, and one content-length.
pub struct ResponseHead {
    /// The content type a body must have, when one is asked for.
    media: Option<&'static str>,
    status: Option<u16>,
    length: Option<usize>,
    age: u32,
    content_types: usize,
    expected_type: bool,
    regular_seen: bool,
}

impl ResponseHead {
    pub fn new(media: Option<&'static str>) -> Self {
        Self {
            media,
            status: None,
            length: None,
            age: 0,
            content_types: 0,
            expected_type: false,
            regular_seen: false,
        }
    }

    /// Takes the next field; false if it breaks a rule.
    pub fn field(&mut self, name: &[u8], value: &[u8]) -> bool {
        if !valid_header_field(name, value) {
            return false;
        }
        if name.starts_with(b":") {
            if self.regular_seen || name != b":status" || self.status.is_some() {
                return false;
            }
            if value.len() != 3 || !value.iter().all(u8::is_ascii_digit) {
                return false;
            }
            let parsed = ((value[0] - b'0') as u16) * 100
                + ((value[1] - b'0') as u16) * 10
                + (value[2] - b'0') as u16;
            if !(100..=599).contains(&parsed) || parsed == 101 {
                return false;
            }
            self.status = Some(parsed);
            return true;
        }

        self.regular_seen = true;
        if is_connection_specific_field(name) || name == b"te" {
            return false;
        }
        if name == b"content-length" {
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return false;
            }
            let parsed = std::str::from_utf8(value)
                .ok()
                .and_then(|text| text.parse().ok());
            let Some(length) = parsed else {
                return false;
            };
            return self.length.replace(length).is_none();
        }
        if name == b"content-type" {
            self.content_types += 1;
            self.expected_type = self
                .media
                .is_none_or(|media| value.eq_ignore_ascii_case(media.as_bytes()));
        } else if name == b"age" {
            self.age = self.age.max(age_seconds(value));
        }
        true
    }

    pub fn status(&self) -> Option<u16> {
        self.status
    }

    pub fn length(&self) -> Option<usize> {
        self.length
    }

    /// Seconds an HTTP cache held the response; of several Age fields, the largest.
    pub fn age(&self) -> u32 {
        self.age
    }

    /// One content type, the one asked for; with none asked for, at most one.
    pub fn typed(&self) -> bool {
        match self.media {
            Some(_) => self.content_types == 1 && self.expected_type,
            None => self.content_types <= 1,
        }
    }
}

/// Makes room for `len` items in a buffer kept from use to use. It doubles as `Vec` does, but not
/// past `limit`, the most the buffer is ever asked to hold, so keeping it costs no more than that.
pub(crate) fn reserve_within<T>(buf: &mut Vec<T>, len: usize, limit: usize) {
    if len > buf.capacity() {
        let grown = (2 * buf.capacity()).min(limit).max(len);
        buf.reserve_exact(grown - buf.len());
    }
}

pub(crate) fn valid_field_value(value: &[u8]) -> bool {
    !value.iter().any(|&byte| matches!(byte, 0 | b'\r' | b'\n'))
        && !value
            .first()
            .is_some_and(|&byte| matches!(byte, b' ' | b'\t'))
        && !value
            .last()
            .is_some_and(|&byte| matches!(byte, b' ' | b'\t'))
}

#[derive(Debug)]
pub enum H2Error {
    Io,
    /// The connection must be closed, not reused.
    Protocol,

    /// Reconnecting recovers.
    Closed,

    /// The server processed nothing of the request: it was never sent, or the server refused its
    /// stream or left it out of a GOAWAY. Sending it again on a new connection is safe.
    Refused,

    /// The upstream answered with this non-200 status. Only that stream ended, so the connection
    /// stays usable.
    BadStatus(u16),

    /// No memory was left to gather the response. Only that stream ended.
    NoRoom,
}
