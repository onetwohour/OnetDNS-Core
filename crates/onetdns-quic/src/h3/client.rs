//! The client side of DoH3: DNS queries out, one result per request in.

use std::collections::{HashMap, HashSet};

use super::control::Control;
use super::message::{
    encode_message, extract_dns_response, oversized_response_status, Extracted, H3Response,
};
use super::{
    close_on_stream_error, fits_connection_buffer, H3Error, H3_REQUEST_CANCELLED,
    H3_REQUEST_REJECTED, MAX_H3_STREAM_BUFFER,
};
use crate::conn::{Connection, QuicError, Role};
use crate::qpack;

#[derive(Default)]
struct RespBuf {
    buf: Vec<u8>,
    done: bool,
}

pub struct H3Client {
    conn: Connection,

    next_bidi: u64,
    resp: HashMap<u64, RespBuf>,

    ready: Vec<(u64, H3Response)>,
    control: Control,
    decoder: qpack::Decoder,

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
            ready: Vec::new(),
            control: Control::new(Role::Client),
            decoder: qpack::Decoder::default(),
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
        let len_s = query.len().to_string();
        let headers: [(&[u8], &[u8]); 6] = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", authority.as_bytes()),
            (b":path", path.as_bytes()),
            (b"content-type", b"application/dns-message"),
            (b"content-length", len_s.as_bytes()),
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
        Ok(id)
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

    fn buffered_bytes(&self) -> usize {
        self.resp
            .values()
            .map(|response| response.buf.len())
            .chain(self.ready.iter().map(|(_, response)| response.held_bytes()))
            .fold(0usize, usize::saturating_add)
    }

    /// One malformed response closes the connection: the next response from that upstream on it
    /// cannot be trusted either.
    fn try_extract(&mut self, id: u64, buf: &[u8]) -> Result<(), QuicError> {
        match extract_dns_response(&mut self.decoder, buf) {
            Extracted::Done(response) => {
                if !fits_connection_buffer(self.buffered_bytes(), response.held_bytes()) {
                    return Err(H3Error::ExcessiveLoad.into());
                }
                self.in_flight.remove(&id);
                self.ready.push((id, response));
                Ok(())
            }
            Extracted::Fatal(error) => Err(error.into()),
            Extracted::Bad | Extracted::Refused(_) => Err(H3Error::Message.into()),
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
        let Some(status) = oversized_response_status(&mut self.decoder, received)? else {
            return Err(H3Error::ExcessiveLoad.into());
        };
        self.in_flight.remove(&id);
        self.ready.push((id, H3Response::NotDns(status)));
        self.conn.stop_sending(id, H3_REQUEST_CANCELLED);
        Ok(())
    }

    /// An HTTP/3 connection error is sent to the peer, the connection is closed, and the error is
    /// returned; the QUIC layer has already reported its own errors. A datagram for a closed
    /// connection goes to the QUIC layer only.
    pub fn recv_datagram(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.conn.recv_datagram(dg)?;
        if self.conn.is_closed() {
            return Ok(());
        }
        self.process_streams()
            .map_err(|error| close_on_stream_error(&mut self.conn, error))
    }

    fn process_streams(&mut self) -> Result<(), QuicError> {
        self.maybe_send_setup()?;
        let resets = self.conn.take_resets();
        let events = self.conn.take_readable();
        let mut completed: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut buffered = self.buffered_bytes();
        for (id, data, fin) in events {
            if id & 0x03 == 0x03 {
                self.control.on_uni(id, &data, fin)?;
                continue;
            }
            if id & 0x03 != 0x00 {
                continue;
            }
            // A request excluded by GOAWAY ends unanswered, so data on its stream is dropped.
            if self.left_out(id) {
                continue;
            }
            // Its result is out, or it was cancelled: what the server sent before seeing
            // STOP_SENDING still arrives, and no state is kept for it.
            if !self.in_flight.contains(&id) {
                continue;
            }
            let rb = self.resp.entry(id).or_default();
            if rb.buf.len().saturating_add(data.len()) > MAX_H3_STREAM_BUFFER {
                let mut received = std::mem::take(&mut rb.buf);
                buffered = buffered.saturating_sub(received.len());
                received.extend_from_slice(&data);
                rb.done = true;
                self.stop_oversized_response(id, &received)?;
                continue;
            }
            if !fits_connection_buffer(buffered, data.len()) {
                return Err(H3Error::ExcessiveLoad.into());
            }
            rb.buf.extend_from_slice(&data);
            buffered += data.len();
            if fin && !rb.done {
                rb.done = true;
                completed.push((id, std::mem::take(&mut rb.buf)));
            }
        }
        self.resp.retain(|_, response| !response.done);
        for (id, buf) in completed {
            self.try_extract(id, &buf)?;
        }
        // After the control stream, so a GOAWAY that came with a reset counts for it.
        for (id, error_code) in resets {
            if id & 0x03 == 0x03 {
                self.control.on_reset(id)?;
            } else {
                self.end_unanswered(id, error_code == H3_REQUEST_REJECTED || self.left_out(id));
            }
        }
        let left_out: Vec<u64> = (self.in_flight.iter().copied())
            .filter(|&id| self.left_out(id))
            .collect();
        for id in left_out {
            self.end_unanswered(id, true);
        }
        Ok(())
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
            self.ready.push((id, result));
        }
    }

    /// One result for each request sent with send_request and not cancelled before it ended.
    pub fn take_responses(&mut self) -> Vec<(u64, H3Response)> {
        std::mem::take(&mut self.ready)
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

    pub fn next_datagram(&mut self) -> Option<Vec<u8>> {
        self.conn.next_datagram()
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
