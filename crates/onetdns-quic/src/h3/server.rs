//! The server side of DoH3: requests in, DNS answers and status codes out.

use onetdns_core::memory::CountedMap;
use onetdns_http2::server::{
    ALLOWED_METHODS, MAX_DNS_MESSAGE, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED,
};
use onetdns_http2::Fields;

use super::control::{send_critical, Control};
use super::frames::{encode_frame, FRAME_GOAWAY};
use super::message::{answer, encode_message, extract_dns_request, Extracted, H3DnsRequest};
use super::{close_on_stream_error, H3_REQUEST_REJECTED};
use crate::conn::{Connection, QuicError, Role};
use crate::varint;

pub struct H3Connection {
    pub(super) conn: Connection,
    /// The ID our GOAWAY announced; requests on it or later streams are not processed.
    goaway: Option<u64>,
    /// Requests whose streams have not ended yet.
    requests: CountedMap<u64, Vec<u8>>,
    /// The bytes of `requests`: taken from their streams, but not handed on, so they still count
    /// against the peer's flow control window.
    buffered: usize,
    /// What `requests` holds in data, by capacity.
    held: usize,
    pub(super) control: Control,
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
            goaway: None,
            requests: CountedMap::default(),
            buffered: 0,
            held: 0,
            control: Control::new(Role::Server),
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

    /// Sends GOAWAY naming the first request stream the client has not opened. Requests on it or
    /// later streams are then rejected unprocessed; requests already started are still taken. Fails
    /// when the control stream cannot be opened, as before the handshake has keys for application
    /// data.
    pub fn go_away(&mut self) -> Result<(), QuicError> {
        if self.goaway.is_some() {
            return Ok(());
        }
        self.maybe_send_control()?;
        let Some(control) = self.control.stream() else {
            return Err(QuicError::StreamLimit);
        };
        let first = self.conn.first_unopened_stream();
        let mut payload = Vec::new();
        varint::write(&mut payload, first);
        let mut frame = Vec::new();
        encode_frame(&mut frame, FRAME_GOAWAY, &payload);
        send_critical(&mut self.conn, control, &frame)?;
        self.goaway = Some(first);
        Ok(())
    }

    /// Mutable payload bytes held by HTTP/3 and the QUIC connection under it. The DoH3 listener's
    /// global memory budget uses it so per-connection caps cannot multiply.
    pub fn retained_payload_bytes(&self) -> usize {
        self.requests
            .held()
            .saturating_add(self.held)
            .saturating_add(self.conn.retained_payload_bytes())
            .saturating_add(self.control.retained_payload_bytes())
    }

    /// The next request that has come whole, read from what the QUIC connection has received.
    /// `ceiling` is what this connection may come to hold; a request whose header list does not fit
    /// under it is rejected unprocessed. An HTTP/3 connection error is sent to the peer, the
    /// connection is closed, and the error is returned. A closed connection has no request: closing
    /// ends every stream, so none could be answered.
    pub fn next_request(&mut self, ceiling: usize) -> Result<Option<H3DnsRequest>, QuicError> {
        if self.conn.is_closed() {
            return Ok(None);
        }
        self.read_streams(ceiling)
            .map_err(|error| close_on_stream_error(&mut self.conn, error))
    }

    fn read_streams(&mut self, ceiling: usize) -> Result<Option<H3DnsRequest>, QuicError> {
        self.maybe_send_control()?;
        while let Some((id, _)) = self.conn.next_reset() {
            if id & 0x03 == 0x02 {
                self.control.on_end(id)?;
            } else {
                self.take_unfinished(id);
            }
        }
        while let Some((id, data, fin)) = self.conn.next_readable() {
            match id & 0x03 {
                0x00 => {
                    let request = self.on_request(id, data, fin, ceiling)?;
                    if request.is_some() {
                        return Ok(request);
                    }
                }
                0x02 => self.control.on_uni(id, &data, fin)?,
                _ => {}
            }
        }
        Ok(None)
    }

    /// Data of request stream `id` as it arrives. The connection reports a stream's end once, with
    /// its last data.
    fn on_request(
        &mut self,
        id: u64,
        data: Vec<u8>,
        fin: bool,
        ceiling: usize,
    ) -> Result<Option<H3DnsRequest>, QuicError> {
        if self.goaway.is_some_and(|refused| id >= refused) {
            // RFC 9114 has the server cancel the requests its GOAWAY refused, freeing their
            // streams.
            if self.conn.reset_stream(id, H3_REQUEST_REJECTED).is_ok() {
                self.conn.stop_sending(id, H3_REQUEST_REJECTED);
            }
            return Ok(None);
        }
        let request = match self.take_unfinished(id) {
            Some(mut request) => {
                request.extend_from_slice(&data);
                request
            }
            None => data,
        };
        if fin {
            return self.extract(id, &request, ceiling.saturating_sub(request.capacity()));
        }
        self.buffered += request.len();
        self.held += request.capacity();
        self.requests.insert(id, request);
        Ok(None)
    }

    fn take_unfinished(&mut self, id: u64) -> Option<Vec<u8>> {
        let request = self.requests.remove(&id)?;
        self.buffered -= request.len();
        self.held -= request.capacity();
        Some(request)
    }

    /// Takes request `id`, whole in `buf`, and rejects it unprocessed when what its header list
    /// takes beyond the largest one the thread keeps does not fit in `ceiling` with what the
    /// connection holds.
    fn extract(
        &mut self,
        id: u64,
        buf: &[u8],
        ceiling: usize,
    ) -> Result<Option<H3DnsRequest>, QuicError> {
        let room = ceiling.saturating_sub(self.retained_payload_bytes());
        let limit = MAX_DNS_MESSAGE.saturating_add(room);
        let sent = match Fields::lend(|head| extract_dns_request(head, limit, id, buf)) {
            Extracted::Done(request) => return Ok(Some(request)),
            Extracted::Fatal(error) => return Err(error.into()),
            Extracted::Unpaid => self.conn.reset_stream(id, H3_REQUEST_REJECTED),
            Extracted::Bad => self.send_status(id, STATUS_BAD_REQUEST.as_bytes()),
            Extracted::Refused(status) => self.send_status(id, status),
        };
        // The peer already refused this stream's reply, so there is just nowhere to send it.
        // Returning the error would close the whole connection.
        match sent {
            Ok(()) | Err(QuicError::StreamClosed) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// See [`answer`] for `max_age`.
    pub fn send_response(&mut self, id: u64, dns: &[u8], max_age: u32) -> Result<(), QuicError> {
        self.conn.send_stream_owned(id, answer(dns, max_age), true)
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

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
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
}

#[cfg(test)]
#[path = "../../tests/unit/h3/server.rs"]
mod tests;
