use std::net::SocketAddr;

use onetdns_proto::walk::{record_at, skip_questions};
use onetdns_proto::{RecordType, EDNS_TCP_KEEPALIVE, RESPONSE_PADDING_BLOCK};
use onetdns_quic::{doq, Connection};
use onetdns_runtime::stream::{refusal, Asked, Ending, Next};
use onetdns_runtime::{RequestCtx, Transport};

use super::quic::{low_bits, record, Largest, Protocol, ServerConn, Turn};

pub(super) struct Doq;

pub(super) struct DoqConn {
    quic: Connection,
    waiting: Option<(u64, Vec<u8>)>,
}

impl ServerConn for DoqConn {
    const STREAM_BYTES: usize = Connection::PEER_STREAM_BYTES;
    const REQUEST_BYTES: usize = doq::MAX_STREAM_BYTES;
    const UNI_STREAMS: u64 = doq::PEER_UNI_STREAMS;

    fn from_quic(mut quic: Connection) -> Self {
        quic.pad_stream_data(doq::stream_bytes(RESPONSE_PADDING_BLOCK));
        Self {
            quic,
            waiting: None,
        }
    }

    fn quic(&self) -> &Connection {
        &self.quic
    }

    fn quic_mut(&mut self) -> &mut Connection {
        &mut self.quic
    }

    fn is_waiting(&self) -> bool {
        self.waiting.is_some()
    }

    fn retained_payload_bytes(&self) -> usize {
        let waiting = self.waiting.as_ref();
        self.quic.retained_payload_bytes() + waiting.map_or(0, |(_, query)| query.capacity())
    }
}

impl DoqConn {
    /// RFC 9250 makes a query that breaks its rules fatal to the connection.
    fn next_query(&mut self, client: SocketAddr) -> Option<(u64, Vec<u8>)> {
        if let Some(waiting) = self.waiting.take() {
            return Some(waiting);
        }
        while self.quic.next_reset().is_some() {}
        let (stream, query) = self.quic.next_stream_request()?;
        if let Some((stage, reason)) = refusal(&query).or_else(|| violation(&query)) {
            record::<Doq>(stage, client, reason);
            self.quic.close(doq::PROTOCOL_ERROR, reason);
            return None;
        }
        Some((stream, query))
    }

    fn reply(&mut self, stream: u64, wire: &[u8], largest: &mut Largest) {
        let Some(message) = doq::message(wire) else {
            let _ = self.quic.reset_stream(stream, doq::UNSPECIFIED_ERROR);
            return;
        };
        largest.answered(message.capacity());
        let _ = self.quic.send_stream_owned(stream, message, true);
    }
}

impl Protocol for Doq {
    type Conn = DoqConn;

    const TRANSPORT: Transport = Transport::DoQ;

    fn ask(&self, conn: &mut DoqConn, turn: Turn<'_, '_>) -> Next {
        let Turn {
            queries,
            client,
            largest,
            ..
        } = turn;
        while let Some((stream, query)) = conn.next_query(client) {
            largest.asked(query.capacity());
            let ctx = RequestCtx {
                src: client,
                transport: Self::TRANSPORT,
                raw: Some(&query),
                auth_identity: conn.quic.client_auth_identity(),
            };
            let wire = match queries.ask(low_bits(stream), &query, &ctx) {
                Asked::Answer(wire) => wire,
                Asked::Silent => &[],
                Asked::Later => continue,
                Asked::Full => {
                    conn.waiting = Some((stream, query));
                    return Next::Room;
                }
            };
            conn.reply(stream, wire, largest);
        }
        Next::Input
    }

    fn answer(
        &self,
        conn: &mut DoqConn,
        stream: u32,
        wire: &[u8],
        _: SocketAddr,
        largest: &mut Largest,
    ) {
        conn.reply(conn.quic.recent_stream(stream), wire, largest);
    }

    fn close(why: Ending) -> (u64, &'static str) {
        match why {
            Ending::Stopped => (doq::NO_ERROR, ""),
            Ending::Overload => (doq::EXCESSIVE_LOAD, "Server resource limit exceeded"),
        }
    }
}

/// RFC 9250.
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
        let (record, end) = record_at(query, pos)?;
        pos = end;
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
