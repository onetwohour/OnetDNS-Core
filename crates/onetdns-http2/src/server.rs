//! DoH (RFC 8484) over HTTP/2 and HTTP/1.1. The same listener also serves Oblivious DoH, Oblivious
//! HTTP and, when shared, a web server.

mod h1;
mod h2;
mod headers;
mod oblivious;
mod target;
#[cfg(test)]
mod testing;
mod web;

pub use h1::{serve_doh_h1, serve_doh_h1_with_deadline_reset, serve_shared_h1_with_deadline_reset};
pub use h2::{serve_doh, serve_doh_with_deadline_reset, serve_shared_with_deadline_reset};
pub use headers::valid_doh_request_headers;
pub use oblivious::{
    GatewayReply, Oblivious, ObliviousHttp, ObliviousReply, MAX_ODOH_MESSAGE, MAX_OHTTP_RESPONSE,
    ODOH_CONFIGS_PATH, ODOH_MEDIA_TYPE, OHTTP_GATEWAY_PATH, OHTTP_KEYS_MEDIA_TYPE,
    OHTTP_REQUEST_MEDIA_TYPE, OHTTP_RESPONSE_MEDIA_TYPE,
};
pub use target::{get_dns_param, match_doh_path};
pub use web::Web;

use std::borrow::Cow;

enum AppResponse {
    Status(&'static str),
    Dns(DohAnswer),
    Http(HttpReply),
    /// Web server response; may exceed the response buffer limit when nothing else is queued.
    Web(HttpReply),
    /// No answer for this request alone: HTTP/2 resets its stream and keeps the connection.
    Reset,
}

/// A response that is not a DNS answer: status, fields after it, and body.
struct HttpReply {
    status: String,
    fields: Vec<(Cow<'static, str>, String)>,
    body: Vec<u8>,
}

impl HttpReply {
    /// RFC 9230: ODoH requests and responses must not be cached.
    fn oblivious_message(body: Vec<u8>) -> Self {
        Self {
            status: "200".to_string(),
            fields: vec![
                ("content-type".into(), ODOH_MEDIA_TYPE.to_string()),
                ("cache-control".into(), "no-cache, no-store".to_string()),
            ],
            body,
        }
    }

    fn odoh_configs(body: Vec<u8>) -> Self {
        Self {
            status: "200".to_string(),
            fields: vec![(
                "content-type".into(),
                "application/octet-stream".to_string(),
            )],
            body,
        }
    }

    /// A status the proxy sends for the target, with an RFC 9209 Proxy-Status naming this proxy.
    fn proxy_status(status: String, parameter: String) -> Self {
        Self {
            status,
            fields: vec![("proxy-status".into(), format!("OnetDNS; {parameter}"))],
            body: Vec::new(),
        }
    }

    /// RFC 9458 allows only fields that say nothing about the encapsulated response.
    fn ohttp_response(body: Vec<u8>) -> Self {
        Self {
            status: "200".to_string(),
            fields: vec![
                ("content-type".into(), OHTTP_RESPONSE_MEDIA_TYPE.to_string()),
                ("cache-control".into(), "private, no-store".to_string()),
            ],
            body,
        }
    }

    fn ohttp_keys(body: Vec<u8>) -> Self {
        Self {
            status: "200".to_string(),
            fields: vec![("content-type".into(), OHTTP_KEYS_MEDIA_TYPE.to_string())],
            body,
        }
    }
}

/// What a DoH request body carries, by its content-type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Media {
    Dns,
    Oblivious,
    OhttpRequest,
    Other,
}

impl Media {
    pub(crate) fn of(content_type: &[u8]) -> Self {
        if content_type.eq_ignore_ascii_case(b"application/dns-message") {
            Media::Dns
        } else if content_type.eq_ignore_ascii_case(ODOH_MEDIA_TYPE.as_bytes()) {
            Media::Oblivious
        } else if content_type.eq_ignore_ascii_case(OHTTP_REQUEST_MEDIA_TYPE.as_bytes()) {
            Media::OhttpRequest
        } else {
            Media::Other
        }
    }
}

/// DoH response body and its HTTP freshness lifetime. This layer does not parse DNS, so whoever
/// built the response measures the lifetime; RFC 8484 caps it at the minimum TTL of the answer
/// section.
pub struct DohAnswer {
    pub body: Vec<u8>,
    /// Cache-Control max-age, in seconds.
    pub max_age: u32,
}

/// The Cache-Control of a DoH answer with this max-age. Private, because what this server answers
/// depends on who asks.
pub struct DohCacheControl(pub u32);

impl DohCacheControl {
    /// The prefix and the ten digits of the largest u32.
    const MAX_LEN: usize = "private, max-age=".len() + 10;

    pub fn value(self) -> StackStr<{ Self::MAX_LEN }> {
        StackStr::new(self)
    }
}

impl std::fmt::Display for DohCacheControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "private, max-age={}", self.0)
    }
}

/// A header value of at most `N` bytes, formatted on the stack: answers go out at query rate, and a
/// string each would be an allocation per answer.
pub struct StackStr<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> StackStr<N> {
    /// Panics when `value` is longer than `N` bytes; callers size `N` for what they format.
    pub fn new(value: impl std::fmt::Display) -> Self {
        let mut s = Self {
            bytes: [0; N],
            len: 0,
        };
        std::fmt::write(&mut s, format_args!("{value}")).expect("The value must fit in N bytes");
        s
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).expect("Only whole strings are written")
    }
}

impl<const N: usize> std::fmt::Write for StackStr<N> {
    /// Refuses a string that does not fit whole, so the bytes stay UTF-8.
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        let slot = self.bytes.get_mut(self.len..end).ok_or(std::fmt::Error)?;
        slot.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The largest DNS message.
pub(crate) const MAX_H2_RESPONSE: usize = u16::MAX as usize;

pub const STATUS_BAD_REQUEST: &str = "400";

/// An answer exists but cannot be sent as is: a server problem, not a bad request.
pub(crate) const STATUS_BAD_GATEWAY: &str = "502";
/// A web request the memory for web requests cannot hold even when no other holds any.
pub(crate) const STATUS_PAYLOAD_TOO_LARGE: &str = "413";
/// The memory for web requests is spent; the same request fits once others are answered.
pub(crate) const STATUS_SERVICE_UNAVAILABLE: &str = "503";
pub const STATUS_METHOD_NOT_ALLOWED: &str = "405";
/// RFC 8484 names this code for a body type the server does not handle.
pub const STATUS_UNSUPPORTED_MEDIA_TYPE: &str = "415";
/// Sent in the Allow header of a 405.
pub const ALLOWED_METHODS: &str = "GET, POST";

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}
