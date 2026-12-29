//! The server side of DoH3: requests in, DNS answers and status codes out.

use std::collections::VecDeque;
use std::sync::Arc;

use onetdns_core::memory::{queue_room, CountedMap};
use onetdns_http2::server::{ALLOWED_METHODS, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED};
use onetdns_http2::Fields;

use super::control::{send_critical, Control};
use super::frames::{encode_frame, FRAME_GOAWAY};
use super::message::{answer_head, encode_message, extract_dns_request, Extracted, H3DnsRequest};
use super::{close_on_stream_error, H3Error, H3_REQUEST_CANCELLED, H3_REQUEST_REJECTED};
use crate::conn::{ClosePeriod, Connection, QuicError, Role};
use crate::varint;

pub struct H3Connection {
    pub(super) conn: Connection,
    /// The first request stream not seen yet.
    next_request: u64,
    /// The ID our GOAWAY announced; requests on it or later streams are not processed.
    goaway: Option<u64>,
    /// Requests whose streams have not ended yet.
    requests: CountedMap<u64, Vec<u8>>,
    ready: VecDeque<H3DnsRequest>,
    /// The request bytes in `requests` and `ready`: taken from their streams, but not handed on, so
    /// they still count against the peer's flow control window.
    buffered: usize,
    /// What `requests` and `ready` hold in data, by capacity.
    held: usize,
    pub(super) control: Control,
    /// The header list of the request being read, kept from request to request.
    head: Fields,
}

impl H3Connection {
    /// What a request stream makes the connection keep at the least: the QUIC stream's state and
    /// the request's entry while it arrives.
    pub const PEER_STREAM_BYTES: usize =
        Connection::PEER_STREAM_BYTES + CountedMap::<u64, Vec<u8>>::LEAST_ENTRY_BYTES;

    pub fn new(mut conn: Connection) -> Self {
        conn.read_streams_as_they_arrive();
        H3Connection {
            conn,
            next_request: 0,
            goaway: None,
            requests: CountedMap::default(),
            ready: VecDeque::new(),
            buffered: 0,
            held: 0,
            control: Control::new(Role::Server),
            head: Fields::default(),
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
        self.requests
            .held()
            .saturating_add(
                self.ready
                    .capacity()
                    .saturating_mul(std::mem::size_of::<H3DnsRequest>()),
            )
            .saturating_add(self.held)
            .saturating_add(self.conn.retained_payload_bytes())
            .saturating_add(self.control.retained_payload_bytes())
            .saturating_add(self.head.retained_bytes())
    }

    /// Takes request `id`, whole in `buf`, if its header list fits while the connection holds no
    /// more than `ceiling`, and rejects it unprocessed otherwise.
    fn try_extract(&mut self, id: u64, buf: &[u8], ceiling: usize) -> Result<(), QuicError> {
        let besides = self.retained_payload_bytes() - self.head.retained_bytes();
        let limit = ceiling.saturating_sub(besides);
        let sent = match extract_dns_request(&mut self.head, limit, id, buf) {
            Extracted::Done(q) => {
                self.buffered += q.wire().len();
                self.held += q.held();
                self.ready.push_back(q);
                return Ok(());
            }
            Extracted::Fatal(error) => return Err(error.into()),
            Extracted::Unpaid => {
                // The list grew to the room left; dropping its buffer gives that back.
                self.head = Fields::default();
                self.conn.reset_stream(id, H3_REQUEST_REJECTED)
            }
            Extracted::Bad => self.send_status(id, STATUS_BAD_REQUEST.as_bytes()),
            Extracted::Refused(status) => self.send_status(id, status),
        };
        // The peer already refused this stream's reply, so there is just nowhere to send it.
        // Returning the error would fail recv_datagram, and the caller would drop the whole
        // connection.
        match sent {
            Ok(()) | Err(QuicError::StreamClosed) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// An HTTP/3 connection error is sent to the peer, the connection is closed, and the error is
    /// returned; the QUIC layer has already reported its own errors. A datagram for a closed
    /// connection goes to the QUIC layer only: closing ends every stream, so their requests cannot
    /// be answered. `room` is what the connection may grow by; a request whose header list does not
    /// fit in what is left of it is rejected unprocessed.
    pub fn recv_datagram(&mut self, dg: &mut [u8], room: usize) -> Result<(), QuicError> {
        let ceiling = self.retained_payload_bytes().saturating_add(room);
        self.conn.recv_datagram(dg)?;
        if self.conn.is_closed() {
            return Ok(());
        }
        self.process_streams(ceiling)
            .map_err(|error| close_on_stream_error(&mut self.conn, error))
    }

    fn process_streams(&mut self, ceiling: usize) -> Result<(), QuicError> {
        self.maybe_send_control()?;
        while let Some((id, _)) = self.conn.next_reset() {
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
                    self.buffered -= request.wire().len();
                    self.held -= request.held();
                }
                !reset
            });
        }
        while let Some((id, data, fin)) = self.conn.next_readable() {
            match id & 0x03 {
                0x00 => self.on_request(id, data, fin, ceiling)?,
                0x02 => self.control.on_uni(id, &data, fin)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Data of request stream `id` as it arrives. The connection reports a stream's end once, with
    /// its last data.
    fn on_request(
        &mut self,
        id: u64,
        data: Vec<u8>,
        fin: bool,
        ceiling: usize,
    ) -> Result<(), QuicError> {
        if self.goaway.is_some_and(|refused| id >= refused) {
            // RFC 9114 has the server cancel the requests its GOAWAY refused, freeing their
            // streams.
            if self.conn.reset_stream(id, H3_REQUEST_REJECTED).is_ok() {
                self.conn.stop_sending(id, H3_REQUEST_REJECTED);
            }
            return Ok(());
        }
        self.next_request = self.next_request.max(id + 4);
        let mut request = self.requests.remove(&id).unwrap_or_default();
        self.buffered -= request.len();
        self.held -= request.capacity();
        if request.is_empty() {
            request = data;
        } else {
            request.extend_from_slice(&data);
        }
        if fin {
            // The request in hand takes part of the room too.
            self.try_extract(id, &request, ceiling.saturating_sub(request.capacity()))
        } else {
            self.buffered += request.len();
            self.held += request.capacity();
            self.requests.insert(id, request);
            Ok(())
        }
    }

    /// The next request whose stream has ended.
    pub fn next_request(&mut self) -> Option<H3DnsRequest> {
        let request = self.ready.pop_front()?;
        if let Some(room) = queue_room(self.ready.len(), self.ready.capacity()) {
            self.ready.shrink_to(room);
        }
        self.buffered -= request.wire().len();
        self.held -= request.held();
        Some(request)
    }

    /// Every request [`H3Connection::next_request`] would give, as (stream, DNS query).
    #[cfg(test)]
    pub(crate) fn take_requests(&mut self) -> Vec<(u64, Vec<u8>)> {
        std::iter::from_fn(|| self.next_request())
            .map(|r| (r.stream_id, r.into_wire()))
            .collect()
    }

    /// See [`answer_head`] for `max_age`.
    pub fn send_response(&mut self, id: u64, dns: &[u8], max_age: u32) -> Result<(), QuicError> {
        let mut response = Vec::new();
        answer_head(&mut response, dns.len(), max_age);
        response.extend_from_slice(dns);
        self.send_encoded_response(id, response)
    }

    /// Sends on request stream `id` a response that is a DNS answer after what [`answer_head`]
    /// wrote for it.
    pub fn send_encoded_response(&mut self, id: u64, response: Vec<u8>) -> Result<(), QuicError> {
        self.conn.send_stream_owned(id, response, true)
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
        self.recv_datagram(&mut dg.to_vec(), usize::MAX)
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

    /// See [`Connection::take_close_period`].
    pub fn take_close_period(&mut self) -> Option<ClosePeriod> {
        self.conn.take_close_period()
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

    /// Request bytes not yet taken as requests, whether the QUIC connection or HTTP/3 holds them.
    pub fn untaken_stream_bytes(&self) -> u64 {
        self.conn.untaken_stream_bytes() + self.buffered as u64
    }

    /// See [`Connection::allow_peer_data`]. HTTP/3 reads requests from their streams as they
    /// arrive, so the request bytes it holds come out of `window` too.
    pub fn allow_peer_data(&mut self, window: u64) {
        self.conn
            .allow_peer_data(window.saturating_sub(self.buffered as u64));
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
