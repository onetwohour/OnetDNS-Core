//! The server side of DoH3: requests in, DNS answers and status codes out.

use std::collections::HashMap;
use std::sync::Arc;

use onetdns_http2::server::{ALLOWED_METHODS, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED};

use super::control::{send_critical, Control};
use super::frames::{encode_frame, FRAME_GOAWAY};
use super::message::{
    encode_message, encode_message_owned, extract_dns_request, Extracted, H3DnsRequest,
};
use super::{
    close_on_stream_error, fits_connection_buffer, hash_map_retained_bytes, H3Error,
    H3_REQUEST_CANCELLED, H3_REQUEST_REJECTED, MAX_H3_STREAM_BUFFER,
};
use crate::conn::{hash_map_entry_bytes, ClosePeriod, Connection, QuicError, Role};
use crate::{qpack, varint};

pub struct H3Connection {
    pub(super) conn: Connection,
    /// The first request stream not seen yet.
    next_request: u64,
    /// The ID our GOAWAY announced; requests on it or later streams are not processed.
    goaway: Option<u64>,
    /// Requests whose streams have not ended yet.
    requests: HashMap<u64, Vec<u8>>,
    ready: Vec<H3DnsRequest>,
    /// The request bytes in `requests` and `ready`, which the connection buffer limit counts.
    buffered: usize,
    /// What `requests` and `ready` hold in data, by capacity.
    held: usize,
    pub(super) control: Control,
    decoder: qpack::Decoder,
}

/// What a request ready to be taken holds in data, by capacity.
fn request_held(request: &H3DnsRequest) -> usize {
    request.wire.capacity() + request.path.capacity()
}

impl H3Connection {
    /// What a request stream makes the connection keep at the least: the QUIC stream's state and
    /// the request's entry while it arrives.
    pub const PEER_STREAM_BYTES: usize =
        Connection::PEER_STREAM_BYTES + hash_map_entry_bytes::<u64, Vec<u8>>();

    /// The most a request stream may carry; more closes the connection with H3_EXCESSIVE_LOAD.
    pub const MAX_REQUEST_BYTES: usize = MAX_H3_STREAM_BUFFER;

    pub fn new(mut conn: Connection) -> Self {
        conn.read_streams_as_they_arrive();
        H3Connection {
            conn,
            next_request: 0,
            goaway: None,
            requests: HashMap::new(),
            ready: Vec::new(),
            buffered: 0,
            held: 0,
            control: Control::new(Role::Server),
            decoder: qpack::Decoder::default(),
        }
    }

    /// Sent once 1-RTT keys exist, even before the handshake completes, so the client has the
    /// settings with the first answers.
    fn maybe_send_control(&mut self) -> Result<(), QuicError> {
        if !self.conn.can_send_app() {
            return Ok(());
        }
        self.control.send_setup(&mut self.conn)
    }

    /// Sends GOAWAY naming the first request stream not seen yet. Requests on it or later streams
    /// are then rejected unprocessed; requests already started are still taken. Fails when the
    /// control stream cannot be opened, as before the handshake has keys for application data.
    pub fn go_away(&mut self) -> Result<(), QuicError> {
        if self.goaway.is_some() {
            return Ok(());
        }
        self.maybe_send_control()?;
        let Some(control) = self.control.stream() else {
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

    /// Mutable payload bytes held by HTTP/3 and the QUIC connection under it. The DoH3 listener's
    /// global memory budget uses it so per-connection caps cannot multiply.
    pub fn retained_payload_bytes(&self) -> usize {
        hash_map_retained_bytes(&self.requests)
            .saturating_add(
                self.ready
                    .capacity()
                    .saturating_mul(std::mem::size_of::<H3DnsRequest>()),
            )
            .saturating_add(self.held)
            .saturating_add(self.conn.retained_payload_bytes())
            .saturating_add(self.control.retained_payload_bytes())
            .saturating_add(self.decoder.retained_payload_bytes())
    }

    fn try_extract(&mut self, id: u64, buf: &[u8]) -> Result<(), QuicError> {
        let status = match extract_dns_request(&mut self.decoder, id, buf) {
            Extracted::Done(q) => {
                if !fits_connection_buffer(self.buffered, q.wire.len()) {
                    return Err(H3Error::ExcessiveLoad.into());
                }
                self.buffered += q.wire.len();
                self.held += request_held(&q);
                self.ready.push(q);
                return Ok(());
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
        self.maybe_send_control()?;
        for (id, _) in self.conn.take_resets() {
            if id & 0x03 == 0x02 {
                self.control.on_reset(id)?;
                continue;
            }
            if let Some(request) = self.requests.remove(&id) {
                self.buffered -= request.len();
                self.held -= request.capacity();
            }
            // The listener takes what is ready after each datagram, so this is rarely not empty.
            self.ready.retain(|request| {
                let reset = request.stream_id == id;
                if reset {
                    self.buffered -= request.wire.len();
                    self.held -= request_held(request);
                }
                !reset
            });
        }
        let events = self.conn.take_readable();
        let mut completed: Vec<(u64, Vec<u8>)> = Vec::new();
        for (id, data, fin) in events {
            if id & 0x03 == 0x02 {
                self.control.on_uni(id, &data, fin)?;
                continue;
            }
            if id & 0x03 != 0x00 {
                continue;
            }
            if self.goaway.is_some_and(|refused| id >= refused) {
                // RFC 9114 has the server cancel the requests its GOAWAY refused, freeing their
                // streams.
                if self.conn.reset_stream(id, H3_REQUEST_REJECTED).is_ok() {
                    self.conn.stop_sending(id, H3_REQUEST_REJECTED);
                }
                continue;
            }
            self.next_request = self.next_request.max(id + 4);
            if !fits_connection_buffer(self.buffered, data.len()) {
                return Err(H3Error::ExcessiveLoad.into());
            }
            let request = self.requests.entry(id).or_default();
            if request.len().saturating_add(data.len()) > MAX_H3_STREAM_BUFFER {
                return Err(H3Error::ExcessiveLoad.into());
            }
            let capacity = request.capacity();
            request.extend_from_slice(&data);
            self.buffered += data.len();
            self.held += request.capacity() - capacity;
            // The connection reports a stream's end once, with its last data.
            if fin {
                let request = self.requests.remove(&id).unwrap_or_default();
                self.buffered -= request.len();
                self.held -= request.capacity();
                completed.push((id, request));
            }
        }

        for (id, buf) in completed {
            self.try_extract(id, &buf)?;
        }
        Ok(())
    }

    pub fn take_requests_meta(&mut self) -> Vec<H3DnsRequest> {
        let ready = std::mem::take(&mut self.ready);
        for request in &ready {
            self.buffered -= request.wire.len();
            self.held -= request_held(request);
        }
        ready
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
        let cache_control = onetdns_http2::DohCacheControl(max_age).value();
        let headers: [(&[u8], &[u8]); 3] = [
            (b":status", b"200"),
            (b"content-type", b"application/dns-message"),
            (b"cache-control", cache_control.as_str().as_bytes()),
        ];
        self.conn
            .send_stream_owned(id, encode_message_owned(&headers, dns), true)
    }

    /// Ends request `id` without a response, as RFC 9114 has a server end a request it processed
    /// and then abandoned.
    pub fn cancel_request(&mut self, id: u64) -> Result<(), QuicError> {
        self.conn.reset_stream(id, H3_REQUEST_CANCELLED)
    }

    pub fn send_status(&mut self, id: u64, status: &[u8]) -> Result<(), QuicError> {
        // A 405 must list the accepted methods, or the client cannot tell what to retry with.
        let headers: [(&[u8], &[u8]); 2] =
            [(b":status", status), (b"allow", ALLOWED_METHODS.as_bytes())];
        let lines = if status == STATUS_METHOD_NOT_ALLOWED.as_bytes() {
            &headers[..]
        } else {
            &headers[..1]
        };
        self.conn
            .send_stream_owned(id, encode_message(lines, &[]), true)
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

    /// Responses go straight to the QUIC connection, so its delivery is theirs.
    pub fn is_delivered(&self) -> bool {
        self.conn.is_delivered()
    }

    /// HTTP/3 reads stream data as it arrives, so this is only what arrived since its last read.
    pub fn untaken_stream_bytes(&self) -> u64 {
        self.conn.untaken_stream_bytes()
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
