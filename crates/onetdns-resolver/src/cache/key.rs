use std::borrow::Borrow;
use std::hash::{Hash, Hasher};

use onetdns_core::Hashed;
use onetdns_proto::{is_hop_by_hop, EdnsOptions, Message, EMPTY_OPT_LEN};

/// Anything longer carries bytes no answer depends on.
pub const MAX_LARGE_QUERY_BYTES: usize = {
    use onetdns_proto::labels::MAX_NAME_LEN as NAME;
    // Type, class, TTL and RDATA length of a record; code and length of an EDNS option.
    const RR: usize = 10;
    const OPTION: usize = 4;
    let header = 12;
    let question = NAME + TYPE_AND_CLASS_LEN;
    // An IXFR request carries the client's SOA: two names and five 32-bit fields.
    let ixfr_soa = NAME + RR + 2 * NAME + 5 * 4;
    // RFC 8467 has clients pad to the next 128 octets.
    let options = OPTION
        + (OPTION + onetdns_security::cookie::MAX_COOKIE_LEN)
        + OPTION
        + (OPTION + 4 + 16)
        + (OPTION + 127);
    header
        + question
        + ixfr_soa
        + EMPTY_OPT_LEN
        + options
        + onetdns_dnssec::tsig::MAX_REQUEST_TSIG_LEN
};

pub(super) const TYPE_AND_CLASS_LEN: usize = 4;

pub(crate) const INLINE_REQUEST_KEY_CAPACITY: usize = 64;

pub(super) const FLAG_BITS: u8 = 5;

/// Equal for requests that one answer serves.
#[derive(Debug, Clone)]
pub enum RequestKey {
    Inline {
        bytes: [u8; INLINE_REQUEST_KEY_CAPACITY],
        len: u8,
    },
    Heap(Box<[u8]>),
}

impl Borrow<[u8]> for RequestKey {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for RequestKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for RequestKey {}

impl Hash for RequestKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl From<&[u8]> for RequestKey {
    fn from(key: &[u8]) -> Self {
        Self::written(key.len(), |out| out.copy_from_slice(key))
    }
}

impl RequestKey {
    fn written(len: usize, write: impl FnOnce(&mut [u8])) -> Self {
        let mut bytes = [0; INLINE_REQUEST_KEY_CAPACITY];
        if let Some(room) = bytes.get_mut(..len) {
            write(room);
            let len = len as u8;
            return Self::Inline { bytes, len };
        }
        let mut bytes = vec![0; len].into_boxed_slice();
        write(&mut bytes);
        Self::Heap(bytes)
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { bytes, len } => &bytes[..usize::from(*len)],
            Self::Heap(bytes) => bytes,
        }
    }

    pub(crate) fn from_request(request: &Message) -> Option<Self> {
        let header = &request.header;
        if header.response
            || header.opcode != 0
            || header.authoritative
            || header.truncated
            || header.recursion_available
            || header.rcode != 0
            || !request.answers.is_empty()
            || !request.authorities.is_empty()
            || !request.additionals.is_empty()
        {
            return None;
        }
        let question = request.question.as_ref()?;
        let edns = request.edns.as_ref();
        if edns.is_some_and(|edns| edns.version != 0) {
            return None;
        }
        let options = edns.map(|edns| &edns.options);
        let options_len: usize = (options.into_iter())
            .flat_map(answer_options)
            .map(|(_, data)| 4 + data.len())
            .sum();
        let name = question.name.as_uncompressed_wire();
        let len = 1 + name.len() + TYPE_AND_CLASS_LEN + options_len;
        // No key is longer than its query, so this one carries bytes no answer depends on.
        if len > MAX_LARGE_QUERY_BYTES {
            return None;
        }
        let flags = key_flags(
            header.recursion_desired,
            header.authentic_data,
            header.checking_disabled,
            request.dnssec_ok(),
        );
        Some(Self::written(len, |out| {
            let mut at = 0;
            let mut put = |bytes: &[u8]| {
                out[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
            };
            put(&[flags]);
            put(name);
            put(&question.qtype.0.to_be_bytes());
            put(&question.qclass.0.to_be_bytes());
            for (code, data) in options.into_iter().flat_map(answer_options) {
                put(&code.to_be_bytes());
                put(&(data.len() as u16).to_be_bytes());
                put(data);
            }
            out[1..1 + name.len()].make_ascii_lowercase();
        }))
    }
}

/// Bit 3 stays 0: keys that older versions left in a shared Redis set it.
pub(super) fn key_flags(rd: bool, ad: bool, cd: bool, dnssec_ok: bool) -> u8 {
    u8::from(rd) | u8::from(ad) << 1 | u8::from(cd) << 2 | u8::from(dnssec_ok) << 4
}

fn answer_options(options: &EdnsOptions) -> impl Iterator<Item = (u16, &[u8])> {
    options.iter().filter(|(code, _)| !is_hop_by_hop(*code))
}

pub(crate) type KeyRef<'a> = Hashed<&'a [u8]>;

#[cfg(test)]
#[path = "../../tests/unit/cache/key.rs"]
mod tests;
