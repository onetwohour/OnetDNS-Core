//! DNS over QUIC (RFC 9250): the client side, and the application error codes sent in a
//! CONNECTION_CLOSE, STOP_SENDING, or RESET_STREAM.

use std::collections::HashSet;

use crate::conn::{Connection, QuicError};

pub const NO_ERROR: u64 = 0x0;
pub const INTERNAL_ERROR: u64 = 0x1;
pub const PROTOCOL_ERROR: u64 = 0x2;
pub const REQUEST_CANCELLED: u64 = 0x3;
pub const EXCESSIVE_LOAD: u64 = 0x4;
pub const UNSPECIFIED_ERROR: u64 = 0x5;

/// What one stream carries at most: a DNS message after its 2-byte length.
pub const MAX_STREAM_BYTES: usize = 2 + u16::MAX as usize;

/// None: RFC 9250 carries each query and its answer on a bidirectional stream the client opens.
pub const PEER_UNI_STREAMS: u64 = 0;

/// What a stream carries for `dns`: the message after its 2-byte length. None for one no stream
/// carries: empty, or longer than the length can say.
pub fn message(dns: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(dns.len()).ok().filter(|&len| len > 0)?;
    let mut message = Vec::with_capacity(2 + dns.len());
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(dns);
    Some(message)
}

/// Where the message a stream begins with ends, once its 2-byte length has come.
pub(crate) fn message_end(stream: &[u8]) -> Option<usize> {
    let len = stream.get(..2)?;
    Some(2 + usize::from(u16::from_be_bytes([len[0], len[1]])))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoqResponse {
    /// The DNS message the server sent back on the query's stream.
    Dns(Vec<u8>),
    /// The server reset the stream.
    Unanswered,
}

/// The client side of DoQ: each query on a stream of its own, one result per query.
pub struct DoqClient {
    conn: Connection,
    next_bidi: u64,
    /// Sent, and neither ended nor cancelled.
    in_flight: HashSet<u64>,
}

impl DoqClient {
    pub fn new(conn: Connection) -> Self {
        DoqClient {
            conn,
            next_bidi: 0,
            in_flight: HashSet::new(),
        }
    }

    /// Sends `query` on a new stream with transaction ID 0, as RFC 9250 requires: the stream pairs
    /// query and answer. A query past the server's stream limit waits for the limit to rise.
    /// Returns the stream.
    pub fn send_query(&mut self, query: &[u8]) -> Result<u64, QuicError> {
        let id = self.next_bidi << 2;
        let mut message = message(query).ok_or(QuicError::Frame)?;
        if let Some(header_id) = message.get_mut(2..4) {
            header_id.fill(0);
        }
        self.conn.send_stream_owned(id, message, true)?;
        self.next_bidi += 1;
        self.in_flight.insert(id);
        self.keep_room_for_answers();
        Ok(id)
    }

    /// Room in the flow control window for a whole answer to each query in flight, beyond what was
    /// taken. Answers are taken whole, so answers that each sent part of themselves could otherwise
    /// fill a smaller window and none of them finish.
    fn keep_room_for_answers(&mut self) {
        let answers = self.in_flight.len() as u64 * MAX_STREAM_BYTES as u64;
        self.conn.allow_peer_data(answers);
    }

    /// The next query whose stream the server has ended or reset. A stream that ends without
    /// exactly one length-prefixed message gives no result; the caller's deadline ends that query.
    pub fn next_response(&mut self) -> Option<(u64, DoqResponse)> {
        let next = loop {
            let (id, response) = if let Some((id, _)) = self.conn.next_reset() {
                (id, DoqResponse::Unanswered)
            } else if let Some((id, message)) = self.conn.next_stream_request() {
                (id, DoqResponse::Dns(message))
            } else {
                break None;
            };
            if self.in_flight.remove(&id) {
                break Some((id, response));
            }
        };
        self.keep_room_for_answers();
        next
    }

    /// Stops waiting for the answer on stream `id`. STOP_SENDING with DOQ_REQUEST_CANCELLED asks
    /// the server to stop, a query not yet sent never goes, and what still arrives on the stream
    /// is dropped.
    pub fn cancel(&mut self, id: u64) {
        if self.in_flight.remove(&id) {
            self.conn.abandon(id, REQUEST_CANCELLED);
        }
    }

    /// Whether a query still waits for its answer.
    pub fn awaits_answer(&self) -> bool {
        !self.in_flight.is_empty()
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

#[cfg(test)]
#[path = "../tests/unit/doq.rs"]
mod tests;
