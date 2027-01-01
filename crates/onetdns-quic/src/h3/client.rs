use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use onetdns_core::memory::{queue_room, Budget, Buffer, Holder, Share};
use onetdns_http2::huffman::LENGTH_VALUE;
use onetdns_http2::media::MAX_DNS_MESSAGE;
use onetdns_http2::{After, Awaited, HttpResponse, Payload, ResponseHead};

use super::control::Control;
use super::message::{decode, encode_message, Broken, Message, Read};
use super::{close_on_stream_error, H3Error, H3_REQUEST_CANCELLED, H3_REQUEST_REJECTED};
use crate::conn::{Connection, QuicError, Role};
use crate::qpack;

struct Asked {
    payload: Payload,
    message: Message,
    awaited: Option<Awaited>,
    held: Option<Buffer>,
}

enum Ends {
    /// After one malformed response the next on that connection cannot be trusted.
    Connection(H3Error),
    Status(u16),
}

impl From<Broken> for Ends {
    fn from(broken: Broken) -> Self {
        Ends::Connection(match broken {
            Broken::Connection(error) => error,
            Broken::Message => H3Error::Message,
        })
    }
}

impl Asked {
    fn read(&mut self, buf: &mut Buffer) -> Result<(), Ends> {
        let Self {
            payload,
            message,
            awaited,
            ..
        } = self;
        let len = message.read(buf, Role::Client, |part| match part {
            Read::Head(section) => {
                let mut head = ResponseHead::new(*payload);
                let mut valid = true;
                decode(section, |line| valid &= head.field(line))?;
                let after = head.after().filter(|_| valid);
                match after.ok_or(Broken::Message)? {
                    After::Head => Ok(false),
                    After::Nothing(status) => Err(Ends::Status(status)),
                    After::Body(body) => {
                        *awaited = Some(body);
                        Ok(true)
                    }
                }
            }
            Read::Content(len) => {
                let within = awaited.is_some_and(|awaited| len <= awaited.limit());
                within.then_some(true).ok_or(Broken::Message.into())
            }
        })?;
        buf.truncate(len);
        Ok(())
    }

    fn end(&self, body: Vec<u8>) -> Result<HttpResponse, Ends> {
        self.message.end(body.len())?;
        let response = self.awaited.and_then(|awaited| awaited.complete(body));
        Ok(response.ok_or(Broken::Message)?)
    }
}

struct Head {
    payload: Payload,
    authority: Box<str>,
    path: Box<str>,
    section: Box<[u8]>,
}

impl Head {
    fn new(payload: Payload, authority: &str, path: &str) -> Self {
        let mut section = Vec::new();
        let fields = payload.request_fields(authority, path, Some(""));
        qpack::encode_field_section(&mut section, fields);
        section.pop();
        Self {
            payload,
            authority: authority.into(),
            path: path.into(),
            section: section.into(),
        }
    }

    fn is_for(&self, payload: Payload, authority: &str, path: &str) -> bool {
        self.payload == payload && *self.authority == *authority && *self.path == *path
    }
}

pub struct H3Client {
    conn: Connection,
    head: Option<Head>,

    next_bidi: u64,

    ready: VecDeque<(u64, HttpResponse, Option<Share>)>,
    control: Control,

    /// What the server's GOAWAY leaves out can be asked again on another connection.
    in_flight: HashMap<u64, Asked>,
    budget: Arc<Budget>,
}

impl H3Client {
    pub fn new(mut conn: Connection) -> Self {
        conn.read_streams_as_they_arrive();
        H3Client {
            conn,
            head: None,
            next_bidi: 0,
            ready: VecDeque::new(),
            control: Control::new(Role::Client),
            in_flight: HashMap::new(),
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

    /// RFC 9114: no new requests after GOAWAY.
    pub fn send_request(
        &mut self,
        authority: &str,
        path: &str,
        body: &[u8],
        payload: Payload,
    ) -> Result<u64, QuicError> {
        if self.is_going_away() {
            return Err(QuicError::GoingAway);
        }
        self.maybe_send_setup()?;
        let id = self.next_bidi << 2;
        let last = self.head.take();
        let last = last.filter(|head| head.is_for(payload, authority, path));
        let head = last.unwrap_or_else(|| Head::new(payload, authority, path));
        let section = &self.head.insert(head).section;
        let write = |out: &mut Vec<u8>| {
            out.extend_from_slice(section);
            LENGTH_VALUE.write(out, body.len() as u32);
        };
        let mut request = encode_message(section.len() + LENGTH_VALUE.max_len(), write, body);
        let body_at = request.len() - body.len();
        payload.clear_id(&mut request[body_at..]);
        self.conn.send_stream_owned(id, request, true)?;
        self.next_bidi += 1;
        let asked = Asked {
            payload,
            message: Message::default(),
            awaited: None,
            held: None,
        };
        self.in_flight.insert(id, asked);
        self.keep_room_for_responses();
        Ok(id)
    }

    fn keep_room_for_responses(&mut self) {
        let responses = self.in_flight.len() as u64 * MAX_DNS_MESSAGE as u64;
        self.conn.allow_peer_data(responses);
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
            let left_out: Vec<u64> = (self.in_flight.keys().copied())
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
        let Some(asked) = self.in_flight.get_mut(&id) else {
            return Ok(());
        };
        let held = match asked.held.take() {
            None => Buffer::adopt(Share::new(self.budget.clone()), data).ok(),
            Some(mut held) => held.extend(&data, usize::MAX).then_some(held),
        };
        let Some(mut buf) = held else {
            self.end(id, HttpResponse::NoRoom, None);
            return Ok(());
        };
        let read = asked.read(&mut buf);
        if read.is_ok() && !fin {
            asked.held = Some(buf);
            return Ok(());
        }
        let (body, share) = buf.into_parts();
        match read.and_then(|()| asked.end(body)) {
            Ok(response) => self.end(id, response, Some(share)),
            Err(Ends::Status(status)) => self.end(id, HttpResponse::Status(status), None),
            Err(Ends::Connection(error)) => return Err(error.into()),
        }
        Ok(())
    }

    fn end(&mut self, id: u64, response: HttpResponse, share: Option<Share>) {
        self.in_flight.remove(&id);
        self.ready.push_back((id, response, share));
        self.conn.stop_sending(id, H3_REQUEST_CANCELLED);
    }

    fn left_out(&self, id: u64) -> bool {
        self.control.peer.goaway.is_some_and(|first| id >= first)
    }

    fn end_unanswered(&mut self, id: u64, unprocessed: bool) {
        if self.in_flight.remove(&id).is_some() {
            let result = if unprocessed {
                HttpResponse::Refused
            } else {
                HttpResponse::Reset
            };
            self.ready.push_back((id, result, None));
        }
    }

    pub fn next_response(&mut self) -> Option<(u64, HttpResponse)> {
        let (id, response, _) = self.ready.pop_front()?;
        if let Some(room) = queue_room(self.ready.len(), self.ready.capacity()) {
            self.ready.shrink_to(room);
        }
        Some((id, response))
    }

    pub fn cancel(&mut self, id: u64) {
        if self.in_flight.remove(&id).is_some() {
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
