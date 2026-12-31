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
#[path = "../tests/unit/testing.rs"]
mod testing;

pub use client::{H2Client, H2Connection, H2Response, ObliviousMedia};
pub use fields::Fields;
pub use server::{
    DohAnswer, DohCacheControl, Errand, GatewayReply, Need, Oblivious, ObliviousHttp,
    ObliviousReply, Refusal, Reply, Request, Site, Web, H1, H2, MAX_ODOH_MESSAGE,
    ODOH_CONFIGS_PATH, ODOH_MEDIA_TYPE, OHTTP_GATEWAY_PATH, OHTTP_KEYS_MEDIA_TYPE,
    OHTTP_REQUEST_MEDIA_TYPE, OHTTP_RESPONSE_MEDIA_TYPE,
};
#[cfg(any(test, feature = "test-server"))]
pub use server::{TestServer, TestWeb};

/// A CR or LF in a value could make headers or split the response.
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

/// TE may stand in request headers, with the value trailers.
pub fn is_connection_specific_field(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding" | b"upgrade"
    )
}

/// RFC 9111.
pub fn age_seconds(value: &[u8]) -> u32 {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    value.iter().fold(0u32, |secs, digit| {
        secs.saturating_mul(10)
            .saturating_add(u32::from(digit - b'0'))
    })
}

pub fn valid_trailer_field(name: &[u8], value: &[u8]) -> bool {
    valid_header_field(name, value)
        && !name.starts_with(b":")
        && !is_connection_specific_field(name)
        && name != b"te"
}

pub struct ResponseHead {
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

    pub fn age(&self) -> u32 {
        self.age
    }

    pub fn typed(&self) -> bool {
        match self.media {
            Some(_) => self.content_types == 1 && self.expected_type,
            None => self.content_types <= 1,
        }
    }
}

/// Doubles as `Vec` does, but not past the most the buffer is asked to hold.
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
    Protocol,

    Closed,

    Refused,

    BadStatus(u16),

    NoRoom,
}
