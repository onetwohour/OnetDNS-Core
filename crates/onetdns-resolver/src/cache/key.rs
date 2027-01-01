use std::borrow::Borrow;

use onetdns_core::Hashed;
use onetdns_proto::{Edns, Message, RData, Record, RecordType, EDNS_PADDING, EMPTY_OPT_LEN};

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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlightKey {
    normalized_wire: Box<[u8]>,
}

impl FlightKey {
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.normalized_wire
    }
}

impl From<&[u8]> for FlightKey {
    fn from(normalized_wire: &[u8]) -> Self {
        Self {
            normalized_wire: normalized_wire.into(),
        }
    }
}

impl Borrow<[u8]> for FlightKey {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Borrow<[u8]> for NormalizedRequestKey {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

/// On the stack up to the inline capacity.
pub enum NormalizedRequestKey {
    Inline {
        bytes: [u8; INLINE_REQUEST_KEY_CAPACITY],
        len: usize,
    },
    Heap(Vec<u8>),
}

impl NormalizedRequestKey {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { bytes, len } => &bytes[..*len],
            Self::Heap(bytes) => bytes,
        }
    }

    pub(crate) fn into_owned(self) -> FlightKey {
        let normalized_wire = match self {
            Self::Inline { bytes, len } => bytes[..len].into(),
            Self::Heap(bytes) => bytes.into_boxed_slice(),
        };
        FlightKey { normalized_wire }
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
        {
            return None;
        }
        let [question] = request.questions.as_slice() else {
            return None;
        };
        let opt = match request.additionals.as_slice() {
            [] => None,
            [record] => Some(record),
            _ => return None,
        };
        let mut options_len = 0;
        if let Some(record) = opt {
            options_len = answer_options_len(record)?;
        }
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
            opt.is_some_and(|record| record.ttl & 0x0000_8000 != 0),
        );
        let write = |out: &mut [u8]| {
            let mut at = 0;
            let mut put = |bytes: &[u8]| {
                out[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
            };
            put(&[flags]);
            put(name);
            put(&question.qtype.0.to_be_bytes());
            put(&question.qclass.0.to_be_bytes());
            for (code, data) in opt.into_iter().flat_map(answer_options) {
                put(&code.to_be_bytes());
                put(&(data.len() as u16).to_be_bytes());
                put(data);
            }
            out[1..1 + name.len()].make_ascii_lowercase();
        };
        Some(if len <= INLINE_REQUEST_KEY_CAPACITY {
            let mut bytes = [0; INLINE_REQUEST_KEY_CAPACITY];
            write(&mut bytes[..len]);
            Self::Inline { bytes, len }
        } else {
            let mut bytes = vec![0; len];
            write(&mut bytes);
            Self::Heap(bytes)
        })
    }
}

/// Bit 3 stays 0: keys that older versions left in a shared Redis set it.
pub(super) fn key_flags(rd: bool, ad: bool, cd: bool, dnssec_ok: bool) -> u8 {
    u8::from(rd) | u8::from(ad) << 1 | u8::from(cd) << 2 | u8::from(dnssec_ok) << 4
}

fn answer_options(opt: &Record) -> impl Iterator<Item = (u16, &[u8])> {
    Edns::options_in(opt).filter(|(code, _)| *code != EDNS_PADDING)
}

fn answer_options_len(record: &Record) -> Option<usize> {
    let RData::Unknown(_, raw) = &record.rdata else {
        return None;
    };
    let version = record.ttl >> 16 & 0xff;
    let read: usize = Edns::options_in(record)
        .map(|(_, data)| 4 + data.len())
        .sum();
    (record.rtype == RecordType::OPT && version == 0 && read == raw.len())
        .then(|| answer_options(record).map(|(_, data)| 4 + data.len()).sum())
}

pub(crate) type KeyRef<'a> = Hashed<&'a [u8]>;

#[cfg(any(test, feature = "testing"))]
#[path = "../../tests/unit/cache/key/testing.rs"]
mod testing;
#[cfg(test)]
#[path = "../../tests/unit/cache/key.rs"]
mod tests;
