//! The client side of DoH3: DNS queries out, one result per request in.

use std::collections::{HashMap, HashSet};

use super::control::{hold_blocked, take_unblocked, Blocked, QpackCtx};
use super::frames::{encode_frame, FRAME_DATA, FRAME_HEADERS};
use super::message::{extract_dns_response, oversized_response_status, Extracted, H3Response};
use super::{
    close_on_stream_error, fits_connection_buffer, H3Error, MAX_H3_STREAMS, MAX_H3_STREAM_BUFFER,
};
use crate::conn::{Connection, QuicError, Role};

pub(super) const H3_REQUEST_CANCELLED: u64 = 0x010c;

#[derive(Default)]
struct RespBuf {
    buf: Vec<u8>,
    done: bool,
    /// The result is out and reading stopped. Data the server sent before seeing STOP_SENDING still
    /// arrives and is dropped; the entry goes when the server ends or resets the stream.
    stopped: bool,
}

pub struct H3Client {
    conn: Connection,
    setup_sent: bool,

    next_bidi: u64,
    resp: HashMap<u64, RespBuf>,

    ready: Vec<(u64, H3Response)>,
    qp: QpackCtx,

    blocked: Vec<Blocked>,

    /// Sent but unanswered. Requests at or above the server's GOAWAY ID are not processed; picking
    /// them from here lets the caller retry them on another connection.
    in_flight: HashSet<u64>,
}

impl H3Client {
    pub fn new(conn: Connection) -> Self {
        H3Client {
            conn,
            setup_sent: false,
            next_bidi: 0,
            resp: HashMap::new(),
            ready: Vec::new(),
            qp: QpackCtx::new(Role::Client),
            blocked: Vec::new(),
            in_flight: HashSet::new(),
        }
    }

    /// The connection stays open and earlier requests can still be answered, but new requests must
    /// go to another connection.
    pub fn is_going_away(&self) -> bool {
        self.qp.peer_control.goaway.is_some()
    }

    fn maybe_send_setup(&mut self) -> Result<(), QuicError> {
        if self.setup_sent {
            return Ok(());
        }
        let ready = (self.conn.is_handshake_complete() && self.conn.can_send_app())
            || self.conn.can_send_early();
        if !ready {
            return Ok(());
        }
        self.qp.send_setup(&mut self.conn)?;
        self.setup_sent = true;
        Ok(())
    }

    pub fn can_send_early(&self) -> bool {
        self.conn.can_send_early()
    }

    /// GoingAway after the server's GOAWAY; RFC 9114 forbids new requests then.
    pub fn send_request(
        &mut self,
        authority: &str,
        path: &str,
        body: &[u8],
    ) -> Result<u64, QuicError> {
        if self.is_going_away() {
            return Err(QuicError::GoingAway);
        }
        self.maybe_send_setup()?;
        let id = self.next_bidi << 2;
        let len_s = body.len().to_string();
        let headers: [(&[u8], &[u8]); 6] = [
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", authority.as_bytes()),
            (b":path", path.as_bytes()),
            (b"content-type", b"application/dns-message"),
            (b"content-length", len_s.as_bytes()),
        ];
        let section = self.qp.encode_headers(&mut self.conn, &headers)?;
        let mut payload = Vec::new();
        encode_frame(&mut payload, FRAME_HEADERS, &section);
        encode_frame(&mut payload, FRAME_DATA, body);
        self.conn.send_stream(id, &payload, true)?;
        self.next_bidi += 1;
        self.in_flight.insert(id);
        Ok(id)
    }

    fn buffered_bytes(&self) -> usize {
        self.resp
            .values()
            .map(|response| response.buf.len())
            .chain(self.blocked.iter().map(|message| message.buf.len()))
            .chain(self.ready.iter().map(|(_, response)| response.held_bytes()))
            .fold(0usize, usize::saturating_add)
    }

    /// One malformed response closes the connection: the next response from that upstream on it
    /// cannot be trusted either.
    fn try_extract(&mut self, id: u64, buf: Vec<u8>) -> Result<(), QuicError> {
        match extract_dns_response(&mut self.qp.dec, id, &buf) {
            Extracted::Done(response) => {
                if self.ready.len() >= MAX_H3_STREAMS
                    || !fits_connection_buffer(self.buffered_bytes(), response.held_bytes())
                {
                    return Err(H3Error::ExcessiveLoad.into());
                }
                self.in_flight.remove(&id);
                self.ready.push((id, response));
                Ok(())
            }
            Extracted::Blocked(waits_for) => {
                let buffered = self.buffered_bytes();
                hold_blocked(&mut self.blocked, buffered, Blocked { id, waits_for, buf })
            }
            Extracted::Fatal(error) => Err(error.into()),
            Extracted::Bad | Extracted::Refused(_) => Err(H3Error::Message.into()),
        }
    }

    /// Ends a response over the stream buffer limit at its final status and refuses the rest of the
    /// body. DNS messages are far below that limit, so such a response has no DNS answer. Closing
    /// the connection would lose its other requests, so only this request ends: the rest of the
    /// body is refused with H3_REQUEST_CANCELLED, and the peer's encoder is told its remaining
    /// header sections will not be decoded.
    ///
    /// ExcessiveLoad when the final response headers have not arrived or wait on the table; a
    /// response of unknown status cannot be buffered past the limit.
    fn stop_oversized_response(&mut self, id: u64, received: Vec<u8>) -> Result<(), QuicError> {
        let Some(status) = oversized_response_status(&mut self.qp.dec, id, received)? else {
            return Err(H3Error::ExcessiveLoad.into());
        };
        if self.ready.len() >= MAX_H3_STREAMS {
            return Err(H3Error::ExcessiveLoad.into());
        }
        self.in_flight.remove(&id);
        self.ready.push((id, H3Response::NotDns(status)));
        self.qp.dec.cancel_stream(id);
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
        match self.maybe_send_setup() {
            Ok(()) | Err(QuicError::FlowControl | QuicError::StreamLimit) => {}
            Err(error) => return Err(error),
        }
        for (id, _) in self.conn.take_resets() {
            if id & 0x03 == 0x03 {
                self.qp.on_reset(id)?;
            } else {
                self.abandon_request(id);
            }
        }
        let events = self.conn.take_readable();
        let mut completed: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut buffered = self.buffered_bytes();
        for (id, data, fin) in events {
            if id & 0x03 == 0x03 {
                self.qp.on_uni(id, &data, fin)?;
                continue;
            }
            if id & 0x03 != 0x00 {
                continue;
            }
            // A request excluded by GOAWAY ends unanswered, so data on its stream is dropped.
            if self.qp.peer_control.goaway.is_some_and(|first| id >= first) {
                continue;
            }
            if !self.resp.contains_key(&id) && self.resp.len() >= MAX_H3_STREAMS {
                return Err(H3Error::ExcessiveLoad.into());
            }
            let rb = self.resp.entry(id).or_default();
            if rb.stopped {
                rb.done |= fin;
                continue;
            }
            if rb.buf.len().saturating_add(data.len()) > MAX_H3_STREAM_BUFFER {
                let mut received = std::mem::take(&mut rb.buf);
                buffered = buffered.saturating_sub(received.len());
                received.extend_from_slice(&data);
                rb.stopped = true;
                rb.done |= fin;
                self.stop_oversized_response(id, received)?;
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
        for message in take_unblocked(&mut self.blocked, self.qp.dec.insert_count()) {
            self.try_extract(message.id, message.buf)?;
        }
        for (id, buf) in completed {
            self.try_extract(id, buf)?;
        }
        if let Some(first_refused) = self.qp.peer_control.goaway {
            let refused: Vec<u64> = self
                .in_flight
                .iter()
                .copied()
                .filter(|id| *id >= first_refused)
                .collect();
            for id in refused {
                self.abandon_request(id);
            }
        }
        self.qp.flush_decoder_stream(&mut self.conn)?;
        Ok(())
    }

    /// Each request yields one result; for one that already has a result, only its leftover stream
    /// state goes. Its header sections will not be decoded any more, so the peer's encoder is told.
    fn abandon_request(&mut self, id: u64) {
        self.resp.remove(&id);
        if !self.in_flight.remove(&id) {
            return;
        }
        self.blocked.retain(|message| message.id != id);
        self.qp.dec.cancel_stream(id);
        self.ready.push((id, H3Response::Unanswered));
    }

    pub fn qpack_insert_count(&self) -> u64 {
        self.qp.enc.insert_count()
    }

    pub fn qpack_known_received(&self) -> u64 {
        self.qp.enc.known_received()
    }

    /// One result for each request sent with send_request.
    pub fn take_responses(&mut self) -> Vec<(u64, H3Response)> {
        std::mem::take(&mut self.ready)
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
