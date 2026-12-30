//! DoQ: DNS over QUIC, one query on each stream.

use std::net::SocketAddr;

use onetdns_proto::{RecordType, EDNS_TCP_KEEPALIVE};
use onetdns_quic::{doq, Connection};
use onetdns_runtime::stream::{refusal, Ending};
use onetdns_runtime::Transport;

use super::quic::{record, Protocol, Query};
use crate::cache::wire::{record_at, skip_questions};

pub(super) struct Doq;

impl Protocol for Doq {
    type Conn = Connection;

    const TRANSPORT: Transport = Transport::DoQ;
    const UNANSWERED: u64 = doq::UNSPECIFIED_ERROR;

    /// RFC 9250 makes a query that breaks its rules fatal to the connection.
    fn next_query(
        &self,
        conn: &mut Connection,
        client: SocketAddr,
        _ceiling: usize,
    ) -> Option<Query> {
        while conn.next_reset().is_some() {}
        let (stream, wire) = conn.next_stream_request()?;
        if let Some((stage, reason)) = refusal(&wire).or_else(|| violation(&wire)) {
            record::<Self>(stage, client, reason);
            conn.close(doq::PROTOCOL_ERROR, reason);
            return None;
        }
        Some(Query {
            stream,
            wire,
            token: None,
        })
    }

    fn frame(wire: &[u8]) -> Vec<u8> {
        // The writer that made it makes none that is longer than its length can say.
        doq::message(wire).unwrap_or_default()
    }

    fn close(why: Ending) -> (u64, &'static str) {
        match why {
            Ending::Stopped => (doq::NO_ERROR, ""),
            Ending::Overload => (doq::EXCESSIVE_LOAD, "Server resource limit exceeded"),
        }
    }
}

/// What RFC 9250 forbids in a query, as the stream already pairs it with its answer and QUIC keeps
/// the connection.
fn violation(query: &[u8]) -> Option<(&'static str, &'static str)> {
    let detail = if query[..2] != [0, 0] {
        "DNS message ID over QUIC must be zero"
    } else if carries_keepalive(query) == Some(true) {
        "edns-tcp-keepalive is not allowed over QUIC"
    } else {
        return None;
    };
    Some(("doq_protocol_error", detail))
}

/// None when the query cannot be read as far as its EDNS options.
fn carries_keepalive(query: &[u8]) -> Option<bool> {
    let count = |at| usize::from(u16::from_be_bytes([query[at], query[at + 1]]));
    let mut pos = skip_questions(query)?;
    for _ in 0..count(6) + count(8) + count(10) {
        let record = record_at(query, pos)?;
        pos = record.end;
        if record.rtype != RecordType::OPT {
            continue;
        }
        let mut options = record.rdata;
        while !options.is_empty() {
            let (&[c0, c1, l0, l1], rest) = options.split_first_chunk()?;
            if u16::from_be_bytes([c0, c1]) == EDNS_TCP_KEEPALIVE {
                return Some(true);
            }
            options = rest.get(usize::from(u16::from_be_bytes([l0, l1]))..)?;
        }
    }
    Some(false)
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doq.rs"]
mod tests;
