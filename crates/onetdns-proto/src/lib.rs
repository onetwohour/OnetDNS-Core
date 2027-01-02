pub mod alias;
pub mod canonical;
mod compression;
mod edns;
pub mod labels;
pub mod master_file;
pub mod message;
pub mod name;
pub mod rdata;
pub mod suffix_map;
mod ttl;
pub mod walk;
pub mod wire;

pub use edns::{
    ede_code, empty_opt, is_hop_by_hop, Edns, EdnsOptions, OptWriter, OptionReader, EDE_OPTION,
    EDNS_CLIENT_MAC, EDNS_CLIENT_SUBNET, EDNS_COOKIE, EDNS_NSID, EDNS_PADDING, EDNS_TCP_KEEPALIVE,
    EMPTY_OPT_LEN, QUERY_PADDING_BLOCK, RESPONSE_PADDING_BLOCK, UNFRAGMENTED_UDP_PAYLOAD,
};
pub use labels::{write_lower_labels, Labels};
pub use message::{Header, Message, Question, ResponseCode};
pub use name::Name;
pub use rdata::{DnsClass, Naptr, RData, Record, RecordType, Soa, MAX_TTL};
pub use ttl::normalize_ttls;
pub use wire::{Reader, Writer};

/// Allocators round up to 16 bytes and add a header.
pub fn heap_block(bytes: usize) -> usize {
    match bytes {
        0 => 0,
        _ => bytes.next_multiple_of(16) + 16,
    }
}

pub fn arc_block(bytes: usize) -> usize {
    heap_block(2 * size_of::<usize>() + bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    Eof,

    Name(String),

    Message(String),

    TooLong { limit: usize },
}

impl std::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoError::Eof => write!(f, "Read past the end of the message"),
            ProtoError::Name(s) => write!(f, "Name parse error: {s}"),
            ProtoError::Message(s) => write!(f, "DNS message error: {s}"),
            ProtoError::TooLong { limit } => {
                write!(f, "DNS message exceeds the {limit}-byte limit")
            }
        }
    }
}

impl std::error::Error for ProtoError {}
