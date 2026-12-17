//! The server side of DoH3: requests in, DNS answers and status codes out.

use std::collections::HashMap;
use std::sync::Arc;

use onetdns_http2::server::{ALLOWED_METHODS, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED};

use super::control::{hold_blocked, send_critical, take_unblocked, Blocked, QpackCtx};
use super::frames::{encode_frame, FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS};
use super::message::{extract_dns_request, Extracted, H3DnsRequest};
use super::{
    close_on_stream_error, fits_connection_buffer, hash_map_retained_bytes, H3Error,
    MAX_H3_STREAMS, MAX_H3_STREAM_BUFFER,
};
use crate::conn::{ClosePeriod, Connection, QuicError, Role};
use crate::varint;

#[derive(Default)]
struct ReqBuf {
    buf: Vec<u8>,
    fin: bool,
    /// Already handed to the caller.
    done: bool,
}

pub struct H3Connection {
    pub(super) conn: Connection,
    control_sent: bool,
    /// The first request stream not seen yet.
    next_request: u64,
    /// The ID our GOAWAY announced; requests on it or later streams are not processed.
    goaway: Option<u64>,
    requests: HashMap<u64, ReqBuf>,
    ready: Vec<H3DnsRequest>,
    pub(super) qp: QpackCtx,

    blocked: Vec<Blocked>,
}

impl H3Connection {
    pub fn new(conn: Connection) -> Self {
        H3Connection {
            conn,
            control_sent: false,
            next_request: 0,
            goaway: None,
            requests: HashMap::new(),
            ready: Vec::new(),
            qp: QpackCtx::new(Role::Server),
            blocked: Vec::new(),
        }
    }

    /// Sent once 1-RTT keys exist, even before the handshake completes: QPACK updates that arrive
    /// in 0-RTT need acknowledgments, and the stream that carries them opens here.
    fn maybe_send_control(&mut self) -> Result<(), QuicError> {
        if self.control_sent || !self.conn.can_send_app() {
            return Ok(());
        }
        self.qp.send_setup(&mut self.conn)?;
        self.control_sent = true;
        Ok(())
    }

    /// Sends GOAWAY naming the first request stream not seen yet. Requests on it or later streams
    /// are then dropped unprocessed, which the client learns from the frame; requests already
    /// started are still taken. Fails when the control stream cannot be opened, as before the
    /// handshake has keys for application data.
    pub fn go_away(&mut self) -> Result<(), QuicError> {
        if self.goaway.is_some() {
            return Ok(());
        }
        self.maybe_send_control()?;
        let (true, Some(control)) = (self.control_sent, self.qp.ctrl_sid) else {
            return Err(QuicError::StreamLimit);
        };
        let mut payload = Vec::new();
        varint::write(&mut payload, self.next_request);
        let mut frame = Vec::new();
        encode_frame(&mut frame, FRAME_GOAWAY, &payload);
        send_critical(&mut self.conn, control, &frame)?;
        self.goaway = Some(self.next_request);
        Ok(())
    }

    fn buffered_bytes(&self) -> usize {
        self.requests
            .values()
            .map(|request| request.buf.len())
            .chain(self.blocked.iter().map(|message| message.buf.len()))
            .chain(self.ready.iter().map(|request| request.wire.len()))
            .fold(0usize, usize::saturating_add)
    }

    /// Mutable payload bytes held by HTTP/3 and the QUIC connection under it. The DoH3 listener's
    /// global memory budget uses it so per-connection caps cannot multiply.
    pub fn retained_payload_bytes(&self) -> usize {
        let requests = hash_map_retained_bytes(&self.requests).saturating_add(
            self.requests.values().fold(0usize, |total, request| {
                total.saturating_add(request.buf.capacity())
            }),
        );
        let blocked = self
            .blocked
            .capacity()
            .saturating_mul(std::mem::size_of::<Blocked>())
            .saturating_add(self.blocked.iter().fold(0usize, |total, message| {
                total.saturating_add(message.buf.capacity())
            }));
        let ready = self
            .ready
            .capacity()
            .saturating_mul(std::mem::size_of::<H3DnsRequest>())
            .saturating_add(self.ready.iter().fold(0usize, |total, request| {
                total
                    .saturating_add(request.wire.capacity())
                    .saturating_add(request.path.capacity())
            }));
        self.conn
            .retained_payload_bytes()
            .saturating_add(requests)
            .saturating_add(blocked)
            .saturating_add(ready)
            .saturating_add(self.qp.retained_payload_bytes())
    }

    fn try_extract(&mut self, id: u64, buf: Vec<u8>) -> Result<(), QuicError> {
        let status = match extract_dns_request(&mut self.qp.dec, id, &buf) {
            Extracted::Done(mut q) => {
                if self.ready.len() >= MAX_H3_STREAMS
                    || !fits_connection_buffer(self.buffered_bytes(), q.wire.len())
                {
                    return Err(H3Error::ExcessiveLoad.into());
                }
                q.stream_id = id;
                self.ready.push(q);
                return Ok(());
            }
            Extracted::Blocked(waits_for) => {
                let buffered = self.buffered_bytes();
                return hold_blocked(&mut self.blocked, buffered, Blocked { id, waits_for, buf });
            }
            Extracted::Fatal(error) => return Err(error.into()),
            Extracted::Bad => STATUS_BAD_REQUEST.as_bytes(),
            Extracted::Refused(status) => status,
        };
        // The peer already refused this stream's reply, so there is just nowhere to send it.
        // Returning the error would fail recv_datagram, and the caller would drop the whole
        // connection.
        match self.send_status(id, status) {
            Ok(()) | Err(QuicError::StreamClosed) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// An HTTP/3 connection error is sent to the peer, the connection is closed, and the error is
    /// returned; the QUIC layer has already reported its own errors. A datagram for a closed
    /// connection goes to the QUIC layer only: closing ends every stream, so their requests cannot
    /// be answered.
    pub fn recv_datagram(&mut self, dg: &[u8]) -> Result<(), QuicError> {
        self.conn.recv_datagram(dg)?;
        if self.conn.is_closed() {
            return Ok(());
        }
        self.process_streams()
            .map_err(|error| close_on_stream_error(&mut self.conn, error))
    }

    fn process_streams(&mut self) -> Result<(), QuicError> {
        match self.maybe_send_control() {
            Ok(()) | Err(QuicError::FlowControl | QuicError::StreamLimit) => {}
            Err(error) => return Err(error),
        }
        for (id, _) in self.conn.take_resets() {
            if id & 0x03 == 0x02 {
                self.qp.on_reset(id)?;
            } else {
                self.requests.remove(&id);
                self.blocked.retain(|message| message.id != id);
                self.ready.retain(|request| request.stream_id != id);
                // A reset request's header sections will never be decoded, so tell the peer's
                // encoder.
                self.qp.dec.cancel_stream(id);
            }
        }
        let events = self.conn.take_readable();
        let mut completed: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut buffered = self.buffered_bytes();
        for (id, data, fin) in events {
            if id & 0x03 == 0x02 {
                self.qp.on_uni(id, &data, fin)?;
                continue;
            }
            if id & 0x03 != 0x00 {
                continue;
            }
            if self.goaway.is_some_and(|refused| id >= refused) {
                continue;
            }
            self.next_request = self.next_request.max(id + 4);
            if !self.requests.contains_key(&id) && self.requests.len() >= MAX_H3_STREAMS {
                return Err(H3Error::ExcessiveLoad.into());
            }
            if !fits_connection_buffer(buffered, data.len()) {
                return Err(H3Error::ExcessiveLoad.into());
            }
            let rb = self.requests.entry(id).or_default();
            if rb.buf.len().saturating_add(data.len()) > MAX_H3_STREAM_BUFFER {
                return Err(H3Error::ExcessiveLoad.into());
            }
            rb.buf.extend_from_slice(&data);
            buffered += data.len();
            if fin {
                rb.fin = true;
            }
            if rb.fin && !rb.done {
                rb.done = true;
                completed.push((id, std::mem::take(&mut rb.buf)));
            }
        }

        for (id, _) in &completed {
            self.requests.remove(id);
        }

        for message in take_unblocked(&mut self.blocked, self.qp.dec.insert_count()) {
            self.try_extract(message.id, message.buf)?;
        }
        for (id, buf) in completed {
            self.try_extract(id, buf)?;
        }
        self.qp.flush_decoder_stream(&mut self.conn)?;
        Ok(())
    }

    pub fn take_requests_meta(&mut self) -> Vec<H3DnsRequest> {
        std::mem::take(&mut self.ready)
    }

    pub fn take_requests(&mut self) -> Vec<(u64, Vec<u8>)> {
        self.take_requests_meta()
            .into_iter()
            .map(|r| (r.stream_id, r.wire))
            .collect()
    }

    pub fn send_response(&mut self, id: u64, dns: &[u8], max_age: u32) -> Result<(), QuicError> {
        self.send_response_owned(id, dns.to_vec(), max_age)
    }

    /// `max_age` is the HTTP freshness lifetime. RFC 8484 caps it at the smallest TTL in the answer
    /// section, so the caller computes it.
    pub fn send_response_owned(
        &mut self,
        id: u64,
        dns: Vec<u8>,
        max_age: u32,
    ) -> Result<(), QuicError> {
        self.maybe_send_control()?;
        let cache_control = onetdns_http2::DohCacheControl(max_age).value();
        let headers: [(&[u8], &[u8]); 3] = [
            (b":status", b"200"),
            (b"content-type", b"application/dns-message"),
            (b"cache-control", cache_control.as_str().as_bytes()),
        ];
        let section = self.qp.encode_headers(&mut self.conn, &headers)?;
        let mut payload = Vec::new();
        encode_frame(&mut payload, FRAME_HEADERS, &section);
        encode_frame(&mut payload, FRAME_DATA, &dns);
        self.conn.send_stream_owned(id, payload, true)
    }

    pub fn send_status(&mut self, id: u64, status: &[u8]) -> Result<(), QuicError> {
        self.maybe_send_control()?;
        // A 405 must list the accepted methods, or the client cannot tell what to retry with.
        let allow: [(&[u8], &[u8]); 2] =
            [(b":status", status), (b"allow", ALLOWED_METHODS.as_bytes())];
        let plain: [(&[u8], &[u8]); 1] = [(b":status", status)];
        let section = if status == STATUS_METHOD_NOT_ALLOWED.as_bytes() {
            self.qp.encode_headers(&mut self.conn, &allow)?
        } else {
            self.qp.encode_headers(&mut self.conn, &plain)?
        };
        let mut payload = Vec::new();
        encode_frame(&mut payload, FRAME_HEADERS, &section);
        self.conn.send_stream_owned(id, payload, true)
    }

    pub fn next_datagram(&mut self) -> Option<Vec<u8>> {
        self.conn.next_datagram()
    }

    pub fn is_handshake_complete(&self) -> bool {
        self.conn.is_handshake_complete()
    }

    pub fn local_connection_id(&self) -> &[u8] {
        self.conn.local_connection_id()
    }

    pub fn peer_transport_params(&self) -> Option<&crate::params::TransportParams> {
        self.conn.peer_transport_params()
    }

    pub fn client_auth_identity(&self) -> Option<&Arc<str>> {
        self.conn.client_auth_identity()
    }

    pub fn is_closed(&self) -> bool {
        self.conn.is_closed()
    }

    /// Whether the closing or draining period has also ended.
    pub fn is_terminated(&self) -> bool {
        self.conn.is_terminated()
    }

    /// Keeps only the state the closing or draining period needs. None for an open connection or
    /// when the period has ended.
    pub fn into_close_period(self) -> Option<ClosePeriod> {
        self.conn.into_close_period()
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
