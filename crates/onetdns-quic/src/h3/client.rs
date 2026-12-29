//! The client side of DoH3: DNS queries out, one result per request in.

use std::collections::{HashMap, HashSet, VecDeque};

use onetdns_core::memory::{extend_within, queue_room};
use onetdns_http2::server::StackStr;
use onetdns_http2::Fields;

use super::control::Control;
use super::message::{
    encode_message, extract_dns_response, oversized_response_status, Extracted, H3Response,
};
use super::{
    close_on_stream_error, H3Error, H3_REQUEST_CANCELLED, H3_REQUEST_REJECTED, MAX_H3_STREAM_BUFFER,
};
use crate::conn::{Connection, QuicError, Role};

/// What it holds grows with the requests in flight: a response each, up to the stream buffer limit,
/// until the caller takes the result.
pub struct H3Client {
    conn: Connection,

    next_bidi: u64,
    /// Responses that have not ended yet.
    resp: HashMap<u64, Vec<u8>>,

    ready: VecDeque<(u64, H3Response)>,
    control: Control,
    /// Response heads are read a field at a time through it.
    fields: Fields,

    /// Sent but unanswered. Requests at or above the server's GOAWAY ID are not processed; picking
    /// them from here lets the caller retry them on another connection.
    in_flight: HashSet<u64>,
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
        }
    }

    /// The connection stays open and earlier requests can still be answered, but new requests must
    /// go to another connection.
    pub fn is_going_away(&self) -> bool {
        self.control.peer.goaway.is_some()
    }

    /// Sends SETTINGS as soon as data can go out, with the first request when that is earlier.
    fn maybe_send_setup(&mut self) -> Result<(), QuicError> {
        let ready = (self.conn.is_handshake_complete() && self.conn.can_send_app())
            || self.conn.can_send_early();
        if !ready {
            return Ok(());
        }
        self.control.send_setup(&mut self.conn)
    }

    pub fn can_send_early(&self) -> bool {
        self.conn.can_send_early()
    }

    /// Sends the DNS message `query` as a POST to `path` on a new stream, with transaction ID 0 as
    /// RFC 8484 recommends: the stream pairs query and answer. GoingAway after the server's GOAWAY;
    /// RFC 9114 forbids new requests then. Returns the stream.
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
        // The DATA frame ends the message and carries the query as it is.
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

    /// Room in the flow control window for a whole response to each request in flight, beyond what
    /// was taken, so the server need not wait on the window to answer them all.
    fn keep_room_for_responses(&mut self) {
        let responses = self.in_flight.len() as u64 * MAX_H3_STREAM_BUFFER as u64;
        self.conn.allow_peer_data(responses);
    }

    /// Sends `message` as it is as a request on a new stream, for tests of the requests a server
    /// refuses, which `send_request` does not make.
    #[cfg(test)]
    pub(crate) fn send_raw_request(&mut self, message: &[u8]) -> Result<u64, QuicError> {
        let id = self.next_bidi << 2;
        self.conn.send_stream(id, message, true)?;
        self.next_bidi += 1;
        self.in_flight.insert(id);
        Ok(id)
    }

    /// One malformed response closes the connection: the next response from that upstream on it
    /// cannot be trusted either.
    fn try_extract(&mut self, id: u64, response: Vec<u8>) -> Result<(), QuicError> {
        match extract_dns_response(&mut self.fields, response) {
            Extracted::Done(response) => {
                self.in_flight.remove(&id);
                self.ready.push_back((id, response));
                Ok(())
            }
            Extracted::Fatal(error) => Err(error.into()),
            Extracted::Bad | Extracted::Refused(_) | Extracted::Unpaid => {
                Err(H3Error::Message.into())
            }
        }
    }

    /// Ends a response over the stream buffer limit at its final status and refuses the rest of the
    /// body. DNS messages are far below that limit, so such a response has no DNS answer. Closing
    /// the connection would lose its other requests, so only this request ends: the rest of the
    /// body is refused with H3_REQUEST_CANCELLED.
    ///
    /// ExcessiveLoad when the final response headers have not arrived; a response of unknown status
    /// cannot be buffered past the limit.
    fn stop_oversized_response(&mut self, id: u64, received: &[u8]) -> Result<(), QuicError> {
        let Some(status) = oversized_response_status(&mut self.fields, received)? else {
            return Err(H3Error::ExcessiveLoad.into());
        };
        self.in_flight.remove(&id);
        self.ready.push_back((id, H3Response::NotDns(status)));
        self.conn.stop_sending(id, H3_REQUEST_CANCELLED);
        Ok(())
    }

    /// An HTTP/3 connection error is sent to the peer, the connection is closed, and the error is
    /// returned; the QUIC layer has already reported its own errors. A datagram for a closed
    /// connection goes to the QUIC layer only.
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
                self.control.on_reset(id)?;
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

    /// Response data on request stream `id` as it arrives. The connection reports a stream's end
    /// once, with its last data.
    fn on_response(&mut self, id: u64, data: Vec<u8>, fin: bool) -> Result<(), QuicError> {
        // A request left out by GOAWAY ends unanswered, and one whose result is out or that was
        // cancelled keeps no state: what the server sent before seeing STOP_SENDING still arrives.
        if self.left_out(id) || !self.in_flight.contains(&id) {
            return Ok(());
        }
        let mut response = self.resp.remove(&id).unwrap_or_default();
        if response.len() + data.len() > MAX_H3_STREAM_BUFFER {
            response.extend_from_slice(&data);
            return self.stop_oversized_response(id, &response);
        }
        if response.is_empty() {
            response = data;
        } else {
            extend_within(&mut response, &data, MAX_H3_STREAM_BUFFER);
        }
        if fin {
            self.try_extract(id, response)
        } else {
            self.resp.insert(id, response);
            Ok(())
        }
    }

    /// Whether the server's GOAWAY leaves request `id` out.
    fn left_out(&self, id: u64) -> bool {
        self.control.peer.goaway.is_some_and(|first| id >= first)
    }

    /// Each request yields one result; for one that already has a result, only its leftover stream
    /// state goes.
    fn end_unanswered(&mut self, id: u64, unprocessed: bool) {
        self.resp.remove(&id);
        if self.in_flight.remove(&id) {
            let result = if unprocessed {
                H3Response::Unprocessed
            } else {
                H3Response::Reset
            };
            self.ready.push_back((id, result));
        }
    }

    /// The next result: one for each request sent with send_request and not cancelled before it
    /// ended.
    pub fn next_response(&mut self) -> Option<(u64, H3Response)> {
        let next = self.ready.pop_front()?;
        if let Some(room) = queue_room(self.ready.len(), self.ready.capacity()) {
            self.ready.shrink_to(room);
        }
        Some(next)
    }

    /// Every result [`H3Client::next_response`] would give.
    #[cfg(test)]
    pub(crate) fn take_responses(&mut self) -> Vec<(u64, H3Response)> {
        std::iter::from_fn(|| self.next_response()).collect()
    }

    /// Stops waiting for the response to request `id`. STOP_SENDING with H3_REQUEST_CANCELLED asks
    /// the server to stop, a request not yet sent never goes, and what still arrives on the stream
    /// is dropped.
    pub fn cancel(&mut self, id: u64) {
        if self.in_flight.remove(&id) {
            self.resp.remove(&id);
            self.conn.abandon(id, H3_REQUEST_CANCELLED);
        }
    }

    /// See [`Connection::next_datagram`].
    pub fn next_datagram(&mut self, out: &mut Vec<u8>) -> bool {
        self.conn.next_datagram(out)
    }

    /// The next datagram in a buffer of its own.
    #[cfg(test)]
    pub(crate) fn take_datagram(&mut self) -> Option<Vec<u8>> {
        self.conn.take_datagram()
    }

    /// Takes a copy of `dg` in, so the caller keeps it as it was.
    #[cfg(test)]
    pub(crate) fn recv_copy(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.recv_datagram(&mut dg.to_vec())
    }

    pub fn is_handshake_complete(&self) -> bool {
        self.conn.is_handshake_complete()
    }

    pub fn can_send_app(&self) -> bool {
        self.conn.can_send_app()
    }

    pub fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }

    /// An already closed connection keeps its first reason.
    pub fn close(&mut self, error: H3Error) {
        self.conn.close(error.code(), error.reason());
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn set_now(&mut self, now_ms: u64) {
        self.conn.set_now(now_ms);
    }

    pub fn on_timeout(&mut self, now_ms: u64) {
        self.conn.on_timeout(now_ms);
    }
}

#[cfg(test)]
mod tests;
