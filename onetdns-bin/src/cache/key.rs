use std::borrow::Borrow;
use std::hash::{Hash, Hasher};

use onetdns_core::Hashed;
use onetdns_proto::{Edns, Message, RData, Record, RecordType, EDNS_PADDING};

use crate::native::MAX_LARGE_QUERY_BYTES;

pub(crate) const INLINE_REQUEST_KEY_CAPACITY: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FlightKey {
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

impl Hash for FlightKey {
    /// Must hash like `[u8]` for the `Borrow` lookups to find it.
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl Borrow<[u8]> for NormalizedRequestKey {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Hash for NormalizedRequestKey {
    /// Must hash like `[u8]`, as its owned form does.
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

/// On the stack up to the inline capacity.
pub(crate) enum NormalizedRequestKey {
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
        let len = 1 + name.len() + 4 + options_len;
        // No key is longer than its query, so this one carries bytes no answer depends on.
        if len > MAX_LARGE_QUERY_BYTES {
            return None;
        }
        let flags = key_flags(
            header.recursion_desired,
            header.authentic_data,
            header.checking_disabled,
            opt.map(|record| record.ttl & 0x0000_8000 != 0),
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

pub(super) fn key_flags(rd: bool, ad: bool, cd: bool, dnssec_ok: Option<bool>) -> u8 {
    u8::from(rd)
        | u8::from(ad) << 1
        | u8::from(cd) << 2
        | u8::from(dnssec_ok.is_some()) << 3
        | u8::from(dnssec_ok == Some(true)) << 4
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

pub(crate) type CacheKey = FlightKey;
pub(crate) type KeyRef<'a> = Hashed<&'a [u8]>;

#[cfg(test)]
#[path = "../../tests/unit/cache/key.rs"]
mod tests;
