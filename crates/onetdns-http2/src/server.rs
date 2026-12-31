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
pub use headers::{Content, RequestHead};
pub use oblivious::{
    Oblivious, MAX_ODOH_MESSAGE, ODOH_CONFIGS_PATH, ODOH_MEDIA_TYPE, OHTTP_GATEWAY_PATH,
    OHTTP_KEYS_MEDIA_TYPE, OHTTP_REQUEST_MEDIA_TYPE, OHTTP_RESPONSE_MEDIA_TYPE,
};
pub use site::{ask, target_to_keep, Need, Reply, Request, Site};
pub use target::{get_dns_param, match_doh_path};
#[cfg(any(test, feature = "test-server"))]
pub use test_server::{DohAnswer, TestServer};
pub use web::{Web, WebRequest};

use std::borrow::Cow;

use onetdns_core::memory::{Body, Holder};

use crate::huffman::{whole_bytes, Numbered};
use crate::line::same_text;
use crate::ObliviousMedia;

pub enum AppResponse<'a> {
    Status(&'static str),
    /// RFC 8484: `max_age` is at most the lowest TTL of the answer.
    Dns {
        wire: &'a [u8],
        max_age: u32,
    },
    Http(HttpReply<'a>),
    /// Ends the request alone, unanswered.
    Reset,
}

pub trait Framing {
    type Sent;

    fn answer(self, wire: &[u8], max_age: u32) -> Self::Sent;

    fn reply<'f>(
        self,
        status: &'f str,
        fields: impl Iterator<Item = (&'f str, &'f str)> + Clone,
        body: Body<'_>,
    ) -> Self::Sent;

    fn reset(self) -> Self::Sent;
}

impl AppResponse<'_> {
    pub fn write_http1(self, out: &mut Vec<u8>) {
        h1::write_app_response(out, self);
    }

    pub fn send<F: Framing>(self, framing: F) -> F::Sent {
        match self {
            AppResponse::Status(status) => {
                // RFC 9110: a 405 lists the accepted methods.
                let allow =
                    (status == STATUS_METHOD_NOT_ALLOWED).then_some(("allow", ALLOWED_METHODS));
                framing.reply(status, allow.into_iter(), Body::Fixed(&[]))
            }
            AppResponse::Dns { wire, max_age } => framing.answer(wire, max_age),
            AppResponse::Http(http) => {
                let fields = field_pairs(&http.fields);
                framing.reply(&http.status, fields, http.body)
            }
            AppResponse::Reset => framing.reset(),
        }
    }
}

impl<'a> AppResponse<'a> {
    pub fn of_http1(response: &'a [u8]) -> Self {
        web::relayed(response)
    }
}

pub type Field = (Cow<'static, str>, Cow<'static, str>);

pub struct HttpReply<'a> {
    status: Cow<'static, str>,
    fields: Cow<'static, [Field]>,
    body: Body<'a>,
}

impl<'a> HttpReply<'a> {
    pub fn new(status: &'static str, fields: Vec<Field>, body: Body<'a>) -> Self {
        let lowercase = |(name, _): &Field| !name.bytes().any(|byte| byte.is_ascii_uppercase());
        debug_assert!(fields.iter().all(lowercase), "HTTP/2 wants lowercase names");
        Self {
            status: Cow::Borrowed(status),
            fields: Cow::Owned(fields),
            body,
        }
    }
}

impl HttpReply<'static> {
    fn ok(fields: &'static [Field], body: Vec<u8>) -> Self {
        Self {
            status: Cow::Borrowed("200"),
            fields: Cow::Borrowed(fields),
            body: Body::Owned(body),
        }
    }

    pub fn sealed(media: ObliviousMedia, body: Vec<u8>) -> Self {
        /// RFC 9230: ODoH messages must not be cached.
        const ODOH: &[Field] = &[
            (
                Cow::Borrowed("content-type"),
                Cow::Borrowed(ODOH_MEDIA_TYPE),
            ),
            (
                Cow::Borrowed("cache-control"),
                Cow::Borrowed("no-cache, no-store"),
            ),
        ];
        /// RFC 9458 allows only fields that say nothing about the encapsulated response.
        const OHTTP: &[Field] = &[
            (
                Cow::Borrowed("content-type"),
                Cow::Borrowed(OHTTP_RESPONSE_MEDIA_TYPE),
            ),
            (
                Cow::Borrowed("cache-control"),
                Cow::Borrowed("private, no-store"),
            ),
        ];
        let fields = match media {
            ObliviousMedia::Odoh => ODOH,
            ObliviousMedia::Ohttp => OHTTP,
        };
        Self::ok(fields, body)
    }

    pub fn odoh_configs(body: Vec<u8>) -> Self {
        const FIELDS: &[Field] = &[(
            Cow::Borrowed("content-type"),
            Cow::Borrowed("application/octet-stream"),
        )];
        Self::ok(FIELDS, body)
    }

    pub fn received_status(status: u16) -> Self {
        let line = status.to_string().into();
        Self::proxy_status(line, format_args!("received-status={status}"))
    }

    pub fn proxy_error(status: &'static str, error: &'static str) -> Self {
        Self::proxy_status(status.into(), format_args!("error={error}"))
    }

    /// RFC 9209.
    fn proxy_status(status: Cow<'static, str>, parameter: std::fmt::Arguments<'_>) -> Self {
        Self {
            status,
            fields: Cow::Owned(vec![(
                Cow::Borrowed("proxy-status"),
                Cow::Owned(format!("OnetDNS; {parameter}")),
            )]),
            body: Body::Fixed(&[]),
        }
    }

    pub fn ohttp_keys(body: Vec<u8>) -> Self {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Media {
    Dns,
    Oblivious,
    OhttpRequest,
    Other,
}

impl Media {
    pub(crate) const fn of(content_type: &[u8]) -> Self {
        if same_text(content_type, DNS_MEDIA_TYPE.as_bytes()) {
            Media::Dns
        } else if same_text(content_type, ODOH_MEDIA_TYPE.as_bytes()) {
            Media::Oblivious
        } else if same_text(content_type, OHTTP_REQUEST_MEDIA_TYPE.as_bytes()) {
            Media::OhttpRequest
        } else {
            Media::Other
        }
    }

    pub(crate) fn max_body(self) -> usize {
        match self {
            Media::Dns => MAX_DNS_MESSAGE,
            Media::Oblivious => MAX_ODOH_MESSAGE,
            Media::OhttpRequest | Media::Other => Holder::Connections.bytes(),
        }
    }
}

/// Private, because the answer depends on who asks.
const MAX_AGE: &str = "private, max-age=";

pub const MAX_AGE_VALUE: Numbered<{ whole_bytes(MAX_AGE) }> = Numbered::new(MAX_AGE);
pub const LENGTH_VALUE: Numbered<0> = Numbered::new("");

pub struct DohCacheControl(pub u32);

impl DohCacheControl {
    const MAX_LEN: usize = MAX_AGE.len() + 10;

    pub fn value(self) -> StackStr<{ Self::MAX_LEN }> {
        StackStr::new(self)
    }
}

impl std::fmt::Display for DohCacheControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{MAX_AGE}{}", self.0)
    }
}

/// On the stack: answers go out at query rate.
pub struct StackStr<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> StackStr<N> {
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
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        let slot = self.bytes.get_mut(self.len..end).ok_or(std::fmt::Error)?;
        slot.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

pub const DNS_MEDIA_TYPE: &str = "application/dns-message";
pub const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

pub const STATUS_BAD_REQUEST: &str = "400";

/// An answer exists but cannot be sent.
pub(crate) const STATUS_BAD_GATEWAY: &str = "502";
pub const STATUS_METHOD_NOT_ALLOWED: &str = "405";
pub const STATUS_CONTENT_TOO_LARGE: &str = "413";
/// RFC 8484.
pub const STATUS_UNSUPPORTED_MEDIA_TYPE: &str = "415";
/// RFC 9110: a 405 lists the accepted methods.
pub const ALLOWED_METHODS: &str = "GET, POST";

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}
