use onetdns_core::memory::Holder;

use crate::text::same_text;

pub const DNS_MEDIA_TYPE: &str = "application/dns-message";
pub const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

pub const ODOH_MEDIA_TYPE: &str = "application/oblivious-dns-message";

/// A type byte and two fields with 16-bit lengths.
pub const MAX_ODOH_MESSAGE: usize = 1 + 2 * (2 + u16::MAX as usize);

pub const OHTTP_REQUEST_MEDIA_TYPE: &str = "message/ohttp-req";

pub const OHTTP_RESPONSE_MEDIA_TYPE: &str = "message/ohttp-res";

pub const OHTTP_KEYS_MEDIA_TYPE: &str = "application/ohttp-keys";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObliviousMedia {
    Odoh,
    Ohttp,
}
