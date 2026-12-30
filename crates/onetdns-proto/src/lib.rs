//! DNS wire format codec, the bottom of this workspace's dependencies: it has no runtime
//! dependencies, and every other crate builds on these types. Parsing is consistently fail-closed
//! and turns ambiguous input into an error. Untrusted network bytes reach this crate first, and
//! what passes here is trusted as is by the layers above.
//!
//! No path here panics because of input bytes; all indexing goes through get or checked_*.

pub mod alias;
pub mod master_file;
pub mod message;
pub mod name;
pub mod rdata;
pub mod suffix_map;
pub mod wire;

pub use message::{
    ede_code, Edns, Header, Message, Question, ResponseCode, EDE_OPTION, EDNS_CLIENT_MAC,
    EDNS_CLIENT_SUBNET, EDNS_PADDING, EDNS_TCP_KEEPALIVE, UNFRAGMENTED_UDP_PAYLOAD,
};
pub use name::{write_lower_labels, Labels, Name};
pub use rdata::{normalize_ttls, DnsClass, Naptr, RData, Record, RecordType, Soa, MAX_TTL};
pub use wire::{Reader, Writer};

/// What an allocation of `bytes` takes from the heap: allocators round it up to 16 bytes and add a
/// header.
pub fn heap_block(bytes: usize) -> usize {
    match bytes {
        0 => 0,
        _ => bytes.next_multiple_of(16) + 16,
    }
}

/// Callers usually map all of these to FORMERR; they stay distinct so logs and tests show which
/// layer refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    /// Read past the remaining bytes; the normal end of a truncated message.
    Eof,

    /// Name syntax: label length, total length, compression pointer rules.
    Name(String),

    /// Message level: section counts, OPT placement, trailing bytes.
    Message(String),
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::Eof => write!(f, "Read past the end of the message"),
            ProtoError::Name(s) => write!(f, "Name parse error: {s}"),
            ProtoError::Message(s) => write!(f, "DNS message error: {s}"),
        }
    }
}

impl std::error::Error for ProtoError {}
