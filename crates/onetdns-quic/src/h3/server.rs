use onetdns_core::memory::CountedMap;
use onetdns_http2::server::{
    doh_request, target_to_keep, Content, Media, MAX_DNS_MESSAGE, STATUS_BAD_REQUEST,
};
use onetdns_http2::{AppResponse, Fields};

use super::control::{send_critical, Control};
use super::frames::{encode_frame, FRAME_GOAWAY};
use super::message::{decoded, encode_response, Broken, Message, Read};
use super::{
    close_on_stream_error, H3Error, H3_NO_ERROR, H3_REQUEST_CANCELLED, H3_REQUEST_REJECTED,
};
use crate::conn::{Connection, QuicError, Role};
use crate::{qpack, varint};

pub struct H3Request {
    pub stream: u64,
    pub target: Box<[u8]>,
    pub media: Option<Media>,
    pub body: Vec<u8>,
}

impl H3Request {
    pub fn held(&self) -> usize {
        self.target.len() + self.body.capacity()
    }
}

#[derive(Default)]
struct Unfinished {
    message: Message,
    head: Option<(Box<[u8]>, Content)>,
    buf: Vec<u8>,
}

enum Refused {
    Connection(H3Error),
    Status(&'static str),
    Unpaid,
}

impl From<Broken> for Refused {
    fn from(broken: Broken) -> Self {
        match broken {
            Broken::Connection(error) => Refused::Connection(error),
            Broken::Message => Refused::Status(STATUS_BAD_REQUEST),
        }
    }
}

impl From<&'static str> for Refused {
    fn from(status: &'static str) -> Self {
        Refused::Status(status)
    }
}

impl Unfinished {
    fn held(&self) -> usize {
        self.head.as_ref().map_or(0, |(target, _)| target.len()) + self.buf.capacity()
    }

    /// A few bytes of a field section can stand for long fields, which `limit` is for.
    fn read(&mut self, doh_path: &str, limit: usize) -> Result<(), Refused> {
        let Self { message, head, buf } = self;
        let len = message.read(buf, Role::Server, |part| match part {
            Read::Head(section) => Fields::lend(|fields| {
                let paid = |fields: &Fields| fields.retained_bytes() <= limit;
                if !decoded(qpack::decode(section, fields, paid))? {
                    return Err(Refused::Unpaid);
                }
                let (target, content) = doh_request(fields)?;
                let target = target_to_keep(doh_path, target, content.media);
                *head = Some((target.into(), content));
                Ok(true)
            }),
            Read::Content(len) => {
                if let Some((_, content)) = head {
                    content.check(len, false)?;
                }
                Ok(true)
            }
        })?;
        buf.truncate(len);
        Ok(())
    }

    fn end(self, stream: u64) -> Result<H3Request, Refused> {
        let body = self.buf;
        self.message.end(body.len())?;
        let (target, content) = self.head.ok_or(STATUS_BAD_REQUEST)?;
        content.check(body.len(), true)?;
        Ok(H3Request {
            stream,
            target,
            media: content.media,
            body,
        })
    }
}

pub struct H3Connection {
    pub(super) conn: Connection,
    goaway: Option<u64>,
    requests: CountedMap<u64, Unfinished>,
    /// Not handed on yet, so they still count against the peer's flow control window.
    buffered: usize,
    held: usize,
    pub(super) control: Control,
}

impl H3Connection {
    pub const PEER_STREAM_BYTES: usize =
        Connection::PEER_STREAM_BYTES + CountedMap::<u64, Unfinished>::LEAST_ENTRY_BYTES;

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

    /// Before the handshake completes, so the settings come with the first answers.
    fn maybe_send_control(&mut self) -> Result<(), QuicError> {
        if !self.conn.can_send_app() {
            return Ok(());
        }
        self.control.send_setup(&mut self.conn)
    }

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

    pub fn retained_payload_bytes(&self) -> usize {
        self.requests
            .held()
            .saturating_add(self.held)
            .saturating_add(self.conn.retained_payload_bytes())
            .saturating_add(self.control.retained_payload_bytes())
    }

    pub fn next_request(
        &mut self,
        doh_path: &str,
        ceiling: usize,
    ) -> Result<Option<H3Request>, QuicError> {
        if self.conn.is_closed() {
            return Ok(None);
        }
        self.read_streams(doh_path, ceiling)
            .map_err(|error| close_on_stream_error(&mut self.conn, error))
    }

    fn read_streams(
        &mut self,
        doh_path: &str,
        ceiling: usize,
    ) -> Result<Option<H3Request>, QuicError> {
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
                    let request = self.on_request((id, data, fin), doh_path, ceiling)?;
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

    fn on_request(
        &mut self,
        (id, data, fin): (u64, Vec<u8>, bool),
        doh_path: &str,
        ceiling: usize,
    ) -> Result<Option<H3Request>, QuicError> {
        if self.goaway.is_some_and(|refused| id >= refused) {
            // RFC 9114: the server cancels what its GOAWAY refused.
            self.reject(id);
            return Ok(None);
        }
        let mut request = match self.take_unfinished(id) {
            Some(mut request) => {
                request.buf.extend_from_slice(&data);
                request
            }
            None => Unfinished {
                buf: data,
                ..Unfinished::default()
            },
        };
        let room = ceiling.saturating_sub(request.held() + self.retained_payload_bytes());
        let read = request.read(doh_path, MAX_DNS_MESSAGE.saturating_add(room));
        let refused = match read {
            Ok(()) if !fin => {
                self.buffered += request.buf.len();
                self.held += request.held();
                self.requests.insert(id, request);
                return Ok(None);
            }
            Ok(()) => match request.end(id) {
                Ok(request) => return Ok(Some(request)),
                Err(refused) => refused,
            },
            Err(refused) => refused,
        };
        match refused {
            Refused::Connection(error) => return Err(error.into()),
            Refused::Unpaid => self.reject(id),
            Refused::Status(status) => {
                self.respond(id, encode_response(AppResponse::Status(status)));
                self.conn.stop_sending(id, H3_NO_ERROR);
            }
        }
        Ok(None)
    }

    fn take_unfinished(&mut self, id: u64) -> Option<Unfinished> {
        let request = self.requests.remove(&id)?;
        self.buffered -= request.buf.len();
        self.held -= request.held();
        Some(request)
    }

    fn reject(&mut self, id: u64) {
        if self.conn.reset_stream(id, H3_REQUEST_REJECTED).is_ok() {
            self.conn.stop_sending(id, H3_REQUEST_REJECTED);
        }
    }

    /// Resets the stream without a response. A client that gave up on it needs neither.
    pub fn respond(&mut self, id: u64, response: Option<Vec<u8>>) {
        let _ = match response {
            Some(response) => self.conn.send_stream_owned(id, response, true),
            None => self.conn.reset_stream(id, H3_REQUEST_CANCELLED),
        };
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn untaken_stream_bytes(&self) -> u64 {
        self.conn.untaken_stream_bytes() + self.buffered as u64
    }

    pub fn allow_peer_data(&mut self, window: u64) {
        self.conn
            .allow_peer_data(window.saturating_sub(self.buffered as u64));
    }
}

#[cfg(test)]
#[path = "../../tests/unit/h3/server.rs"]
mod tests;
