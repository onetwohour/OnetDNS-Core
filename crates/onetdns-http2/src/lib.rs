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

pub use client::{
    After, Awaited, H2Client, H2Connection, HttpResponse, ObliviousMedia, Payload, ResponseHead,
};
pub use fields::Fields;
pub use server::{
    AppResponse, DohCacheControl, HttpReply, Need, Oblivious, Refusal, Reply, Request, Site, Web,
    H1, H2, MAX_ODOH_MESSAGE, ODOH_CONFIGS_PATH, ODOH_MEDIA_TYPE, OHTTP_GATEWAY_PATH,
    OHTTP_KEYS_MEDIA_TYPE, OHTTP_REQUEST_MEDIA_TYPE, OHTTP_RESPONSE_MEDIA_TYPE,
};
#[cfg(any(test, feature = "test-server"))]
pub use server::{DohAnswer, TestServer, TestWeb};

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

pub fn valid_trailer_field(name: &[u8], value: &[u8]) -> bool {
    valid_header_field(name, value)
        && !name.starts_with(b":")
        && !is_connection_specific_field(name)
        && name != b"te"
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
