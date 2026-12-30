//! DoH (RFC 8484) over HTTP/2 and HTTP/1.1. The same listener also serves Oblivious DoH, Oblivious
//! HTTP and, when shared, a web server.

mod h1;
mod h2;
mod headers;
mod oblivious;
mod site;
mod target;
#[cfg(any(test, feature = "test-server"))]
mod test_server;
#[cfg(test)]
#[path = "../tests/unit/server/testing.rs"]
mod testing;
mod web;

pub use h1::H1;
pub use h2::H2;
pub use headers::valid_doh_request_headers;
pub use oblivious::{
    GatewayReply, Oblivious, ObliviousHttp, ObliviousReply, MAX_ODOH_MESSAGE, ODOH_CONFIGS_PATH,
    ODOH_MEDIA_TYPE, OHTTP_GATEWAY_PATH, OHTTP_KEYS_MEDIA_TYPE, OHTTP_REQUEST_MEDIA_TYPE,
    OHTTP_RESPONSE_MEDIA_TYPE,
};
pub use site::{Errand, Need, Reply, Request, Site};
pub use target::{get_dns_param, match_doh_path};
#[cfg(any(test, feature = "test-server"))]
pub use test_server::{TestServer, TestWeb};
pub use web::{Refusal, Web};

use std::borrow::Cow;
use std::sync::{Arc, OnceLock};

use onetdns_core::memory::{Budget, Holder};

/// What the requests on every DoH listener over TCP may hold together.
fn doh_budget() -> Arc<Budget> {
    static BUDGET: OnceLock<Arc<Budget>> = OnceLock::new();
    BUDGET
        .get_or_init(|| Arc::new(Budget::new(Holder::DohRequests.bytes())))
        .clone()
}

enum AppResponse<'a> {
    Status(&'static str),
    Dns {
        wire: &'a [u8],
        max_age: u32,
    },
    Http(HttpReply),
    /// No answer for this request alone: HTTP/2 resets its stream and keeps the connection.
    Reset,
}

/// A header field's name and value.
type Field = (Cow<'static, str>, Cow<'static, str>);

/// A response that is not a DNS answer: status, fields after it, and body. The replies this server
/// makes borrow their status and fields; only what it relays is copied.
struct HttpReply {
    status: Cow<'static, str>,
    fields: Cow<'static, [Field]>,
    body: Vec<u8>,
}

impl HttpReply {
    fn ok(fields: &'static [Field], body: Vec<u8>) -> Self {
        Self {
            status: Cow::Borrowed("200"),
            fields: Cow::Borrowed(fields),
            body,
        }
    }

    /// RFC 9230: ODoH requests and responses must not be cached.
    fn oblivious_message(body: Vec<u8>) -> Self {
        const FIELDS: &[Field] = &[
            (
                Cow::Borrowed("content-type"),
                Cow::Borrowed(ODOH_MEDIA_TYPE),
            ),
            (
                Cow::Borrowed("cache-control"),
                Cow::Borrowed("no-cache, no-store"),
            ),
        ];
        Self::ok(FIELDS, body)
    }

    fn odoh_configs(body: Vec<u8>) -> Self {
        const FIELDS: &[Field] = &[(
            Cow::Borrowed("content-type"),
            Cow::Borrowed("application/octet-stream"),
        )];
        Self::ok(FIELDS, body)
    }

    /// A status the proxy sends for the target, with an RFC 9209 Proxy-Status naming this proxy.
    fn proxy_status(status: Cow<'static, str>, parameter: std::fmt::Arguments<'_>) -> Self {
        Self {
            status,
            fields: Cow::Owned(vec![(
                Cow::Borrowed("proxy-status"),
                Cow::Owned(format!("OnetDNS; {parameter}")),
            )]),
            body: Vec::new(),
        }
    }

    /// RFC 9458 allows only fields that say nothing about the encapsulated response.
    fn ohttp_response(body: Vec<u8>) -> Self {
        const FIELDS: &[Field] = &[
            (
                Cow::Borrowed("content-type"),
                Cow::Borrowed(OHTTP_RESPONSE_MEDIA_TYPE),
            ),
            (
                Cow::Borrowed("cache-control"),
                Cow::Borrowed("private, no-store"),
            ),
        ];
        Self::ok(FIELDS, body)
    }

    fn ohttp_keys(body: Vec<u8>) -> Self {
        const FIELDS: &[Field] = &[(
            Cow::Borrowed("content-type"),
            Cow::Borrowed(OHTTP_KEYS_MEDIA_TYPE),
        )];
        Self::ok(FIELDS, body)
    }
}

fn field_pairs(fields: &[Field]) -> impl Iterator<Item = (&str, &str)> + Clone {
    fields
        .iter()
        .map(|(name, value)| (name.as_ref(), value.as_ref()))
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

    /// The largest body of this type, or None when only the memory for requests bounds it.
    pub(crate) fn max_body(self) -> Option<usize> {
        match self {
            Media::Dns => Some(MAX_DNS_MESSAGE),
            Media::Oblivious => Some(MAX_ODOH_MESSAGE),
            Media::OhttpRequest | Media::Other => None,
        }
    }
}

/// A DNS answer over HTTP. RFC 8484 caps `max_age` at the minimum TTL of the answer section, which
/// this layer does not parse.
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
pub const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

pub const STATUS_BAD_REQUEST: &str = "400";

/// An answer exists but cannot be sent as is: a server problem, not a bad request.
pub(crate) const STATUS_BAD_GATEWAY: &str = "502";
pub const STATUS_METHOD_NOT_ALLOWED: &str = "405";
pub const STATUS_CONTENT_TOO_LARGE: &str = "413";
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
