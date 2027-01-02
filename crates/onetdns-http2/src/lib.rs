pub mod bhttp;
pub mod client;
pub mod fields;
pub mod frame;
pub mod hpack;
pub mod huffman;
pub mod line;
pub mod media;
pub mod scratch;
pub mod server;
pub(crate) mod table;
pub(crate) mod text;
pub(crate) mod wire;

#[cfg(test)]
#[path = "../tests/unit/testing.rs"]
mod testing;

pub use crate::media::{
    ObliviousMedia, MAX_ODOH_MESSAGE, ODOH_MEDIA_TYPE, OHTTP_KEYS_MEDIA_TYPE,
    OHTTP_REQUEST_MEDIA_TYPE, OHTTP_RESPONSE_MEDIA_TYPE,
};
pub use client::{After, Awaited, H2Client, H2Connection, HttpResponse, Payload, ResponseHead};
pub use fields::Fields;
pub use line::{Coded, Kind, Line, Method, Named};
pub use server::{
    AppResponse, DohCacheControl, Field, HttpReply, Need, Oblivious, Reply, Request, Site, Web,
    WebRequest, H1, H2, ODOH_CONFIGS_PATH, OHTTP_GATEWAY_PATH,
};

#[cfg(any(test, feature = "test-server"))]
pub use server::{DohAnswer, TestServer};

/// Doubles as `Vec` does, but not past the most the buffer is asked to hold.
pub(crate) fn reserve_within<T>(buf: &mut Vec<T>, len: usize, limit: usize) {
    if len > buf.capacity() {
        let grown = (2 * buf.capacity()).min(limit).max(len);
        buf.reserve_exact(grown - buf.len());
    }
}

pub(crate) fn valid_field_value(value: &[u8]) -> bool {
    let breaks = |broken, &byte: &u8| broken | matches!(byte, 0 | b'\r' | b'\n');
    let blank = |end: Option<&u8>| matches!(end, Some(b' ' | b'\t'));
    !value.iter().fold(false, breaks) && !blank(value.first()) && !blank(value.last())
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
