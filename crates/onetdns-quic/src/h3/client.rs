use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use onetdns_core::memory::{queue_room, Budget, Buffer, Holder, Share};
use onetdns_http2::server::{StackStr, MAX_DNS_MESSAGE};
use onetdns_http2::Fields;

use super::control::Control;
use super::message::{encode_message, extract_dns_response, Extracted, H3Response};
use super::{close_on_stream_error, H3Error, H3_REQUEST_CANCELLED, H3_REQUEST_REJECTED};
use crate::conn::{Connection, QuicError, Role};

pub struct H3Client {
    conn: Connection,

    next_bidi: u64,
    resp: HashMap<u64, Buffer>,

    ready: VecDeque<(u64, H3Response, Option<Share>)>,
    control: Control,
    fields: Fields,

    /// What the server's GOAWAY leaves out can be asked again on another connection.
    in_flight: HashSet<u64>,
    budget: Arc<Budget>,
}

impl H3Client {
    pub fn new(mut conn: Connection) -> Self {
        conn.read_streams_as_they_arrive();
        H3Client {
            conn,
            next_bidi: 0,
            resp: HashMap::new(),
            ready: VecDeque::new(),
            control: Control::new(Role::Client),
            fields: Fields::default(),
            in_flight: HashSet::new(),
            budget: Holder::UpstreamResponses.budget().clone(),
        }
    }

    pub fn is_going_away(&self) -> bool {
        self.control.peer.goaway.is_some()
    }

    fn maybe_send_setup(&mut self) -> Result<(), QuicError> {
        let ready = (self.conn.is_handshake_complete() && self.conn.can_send_app())
            || self.conn.can_send_early();
        if !ready {
            return Ok(());
        }
        self.control.send_setup(&mut self.conn)
    }

    /// RFC 8484: transaction ID 0. RFC 9114: no new requests after GOAWAY.
    pub fn send_request(
        &mut self,
        authority: &str,
        path: &str,
        query: &[u8],
    ) -> Result<u64, QuicError> {
        if self.is_going_away() {
            return Err(QuicError::GoingAway);
        }
        self.maybe_send_setup()?;
        let id = self.next_bidi << 2;
        let len_s = StackStr::<20>::new(query.len());
        let headers: [(&[u8], &[u8]); 6] = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", authority.as_bytes()),
            (b":path", path.as_bytes()),
            (b"content-type", b"application/dns-message"),
            (b"content-length", len_s.as_str().as_bytes()),
        ];
        let mut message = encode_message(&headers, query);
        let id_at = message.len() - query.len();
        if let Some(header_id) = message.get_mut(id_at..id_at + 2) {
            header_id.fill(0);
        }
        self.conn.send_stream_owned(id, message, true)?;
        self.next_bidi += 1;
        self.in_flight.insert(id);
        self.keep_room_for_responses();
        Ok(id)
    }

    fn keep_room_for_responses(&mut self) {
        let responses = self.in_flight.len() as u64 * MAX_DNS_MESSAGE as u64;
        self.conn.allow_peer_data(responses);
    }

    /// After one malformed response the next on that connection cannot be trusted.
    fn try_extract(&mut self, id: u64, response: Buffer) -> Result<(), QuicError> {
        let (message, share) = response.into_parts();
        match extract_dns_response(&mut self.fields, message) {
            Extracted::Done(response) => {
                self.in_flight.remove(&id);
                let share = matches!(response, H3Response::Dns { .. }).then_some(share);
                self.ready.push_back((id, response, share));
                Ok(())
            }
            Extracted::Fatal(error) => Err(error.into()),
            Extracted::Bad | Extracted::Refused(_) | Extracted::Unpaid => {
                Err(H3Error::Message.into())
            }
        }
    }

    fn refuse_response(&mut self, id: u64) {
        self.in_flight.remove(&id);
        self.ready.push_back((id, H3Response::NoRoom, None));
        self.conn.stop_sending(id, H3_REQUEST_CANCELLED);
    }

    pub fn recv_datagram(&mut self, dg: &mut [u8]) -> Result<(), QuicError> {
        self.conn.recv_datagram(dg)?;
        if self.conn.is_closed() {
            return Ok(());
        }
        self.process_streams()
            .map_err(|error| close_on_stream_error(&mut self.conn, error))
    }

    fn process_streams(&mut self) -> Result<(), QuicError> {
        self.maybe_send_setup()?;
        while let Some((id, data, fin)) = self.conn.next_readable() {
            match id & 0x03 {
                0x00 => self.on_response(id, data, fin)?,
                0x03 => self.control.on_uni(id, &data, fin)?,
                _ => {}
            }
        }
        // After the control stream, so a GOAWAY that came with a reset counts for it.
        while let Some((id, error_code)) = self.conn.next_reset() {
            if id & 0x03 == 0x03 {
                self.control.on_end(id)?;
            } else {
                self.end_unanswered(id, error_code == H3_REQUEST_REJECTED || self.left_out(id));
            }
        }
        if self.control.peer.goaway.is_some() {
            let left_out: Vec<u64> = (self.in_flight.iter().copied())
                .filter(|&id| self.left_out(id))
                .collect();
            for id in left_out {
                self.end_unanswered(id, true);
            }
        }
        self.keep_room_for_responses();
        Ok(())
    }

    fn on_response(&mut self, id: u64, data: Vec<u8>, fin: bool) -> Result<(), QuicError> {
        // What the server sent before it saw STOP_SENDING still arrives.
        if self.left_out(id) || !self.in_flight.contains(&id) {
            return Ok(());
        }
        let held = match self.resp.remove(&id) {
            None => Buffer::adopt(Share::new(self.budget.clone()), data).ok(),
            Some(mut response) => response.extend(&data, usize::MAX).then_some(response),
        };
        let Some(response) = held else {
            self.refuse_response(id);
            return Ok(());
        };
        if fin {
            self.try_extract(id, response)
        } else {
            self.resp.insert(id, response);
            Ok(())
        }
    }

    fn left_out(&self, id: u64) -> bool {
        self.control.peer.goaway.is_some_and(|first| id >= first)
    }

    fn end_unanswered(&mut self, id: u64, unprocessed: bool) {
        self.resp.remove(&id);
        if self.in_flight.remove(&id) {
            let result = if unprocessed {
                H3Response::Unprocessed
            } else {
                H3Response::Reset
            };
            self.ready.push_back((id, result, None));
        }
    }

    pub fn next_response(&mut self) -> Option<(u64, H3Response)> {
        let (id, response, _) = self.ready.pop_front()?;
        if let Some(room) = queue_room(self.ready.len(), self.ready.capacity()) {
            self.ready.shrink_to(room);
        }
        Some((id, response))
    }

    pub fn cancel(&mut self, id: u64) {
        if self.in_flight.remove(&id) {
            self.resp.remove(&id);
            self.conn.abandon(id, H3_REQUEST_CANCELLED);
        }
    }

    pub fn awaits_answer(&self) -> bool {
        !self.in_flight.is_empty()
    }

    pub fn close(&mut self, error: H3Error) {
        self.conn.close(error.code(), error.reason());
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

#[cfg(test)]
#[path = "../../tests/unit/h3/client.rs"]
mod tests;
