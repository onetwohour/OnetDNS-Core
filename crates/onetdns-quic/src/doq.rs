use std::collections::HashSet;

use crate::conn::{Connection, QuicError};

pub const NO_ERROR: u64 = 0x0;
pub const INTERNAL_ERROR: u64 = 0x1;
pub const PROTOCOL_ERROR: u64 = 0x2;
pub const REQUEST_CANCELLED: u64 = 0x3;
pub const EXCESSIVE_LOAD: u64 = 0x4;
pub const UNSPECIFIED_ERROR: u64 = 0x5;

/// A DNS message after its 2-byte length.
pub const MAX_STREAM_BYTES: usize = 2 + u16::MAX as usize;

/// RFC 9250 uses only bidirectional streams that the client opens.
pub const PEER_UNI_STREAMS: u64 = 0;

pub fn message(dns: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(dns.len()).ok().filter(|&len| len > 0)?;
    let mut message = Vec::with_capacity(2 + dns.len());
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(dns);
    Some(message)
}

pub(crate) fn message_end(stream: &[u8]) -> Option<usize> {
    let len = stream.get(..2)?;
    Some(2 + usize::from(u16::from_be_bytes([len[0], len[1]])))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoqResponse {
    Dns(Vec<u8>),
    Unanswered,
}

pub struct DoqClient {
    conn: Connection,
    next_bidi: u64,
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

    /// RFC 9250: transaction ID 0.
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

    /// Half-sent answers could fill a smaller window, and none of them would finish.
    fn keep_room_for_answers(&mut self) {
        let answers = self.in_flight.len() as u64 * MAX_STREAM_BYTES as u64;
        self.conn.allow_peer_data(answers);
    }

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

    pub fn cancel(&mut self, id: u64) {
        if self.in_flight.remove(&id) {
            self.conn.abandon(id, REQUEST_CANCELLED);
        }
    }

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
