//! The HTTP/2 client: [`H2Connection`] speaks the protocol, and [`H2Client`] runs one over a
//! blocking stream.

mod connection;

use std::io::{Read, Write};

use crate::frame::frame_type;
use crate::wire::read_frame_into;
use crate::H2Error;
pub use connection::{H2Connection, H2Response};
use connection::{Payload, KEY_CONFIGS, OBLIVIOUS, OHTTP};

/// What an opaque relayed POST carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObliviousMedia {
    /// An ObliviousDoHMessage (RFC 9230).
    Odoh,
    /// An Encapsulated Request, answered by an Encapsulated Response (RFC 9458).
    Ohttp,
}

/// HTTP/2 client for a DoH upstream, a request at a time. `S` provides the transport (TLS);
/// [`H2Connection`] does the HTTP/2.
pub struct H2Client<S> {
    stream: S,
    conn: H2Connection,
    /// The last frame read, kept so reading a response does not allocate for it.
    frame: Vec<u8>,
}

impl<S: Read + Write> H2Client<S> {
    /// Sends the preface and SETTINGS in one write.
    pub fn connect(stream: S) -> Result<Self, H2Error> {
        let mut client = H2Client {
            stream,
            conn: H2Connection::new(),
            frame: Vec::new(),
        };
        client.send()?;
        Ok(client)
    }

    pub fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    pub fn rest(&mut self) {
        self.frame = Vec::new();
        self.conn.rest();
    }

    /// POSTs DNS `dns_wire` with ID 0, as [`H2Connection::query`] does. The answer comes with the
    /// seconds an HTTP cache held it.
    pub fn query(
        &mut self,
        authority: &str,
        path: &str,
        dns_wire: &[u8],
    ) -> Result<(Vec<u8>, u32), H2Error> {
        let stream = self.conn.query(authority, path, dns_wire)?;
        self.response(stream, false, |_| {})
    }

    /// Sends a PING ahead of the query for a two-stage deadline. A reused connection may be dead,
    /// and that is unknown until something is sent. A PING reply proves it alive, so `on_alive` can
    /// extend the deadline to give the upstream time to resolve; without one the connection is dead
    /// and the query gives up early.
    pub fn query_probed(
        &mut self,
        authority: &str,
        path: &str,
        dns_wire: &[u8],
        on_alive: impl FnOnce(&mut S),
    ) -> Result<(Vec<u8>, u32), H2Error> {
        self.conn.ping();
        let stream = self.conn.query(authority, path, dns_wire)?;
        self.response(stream, true, on_alive)
    }

    /// `query_probed` for an ObliviousDoHMessage or an Encapsulated Request. A non-200 status comes
    /// back as `H2Error::BadStatus` with its code, which an ODoH client acts on: 401 means a stale
    /// key.
    pub fn oblivious_probed(
        &mut self,
        authority: &str,
        path: &str,
        message: &[u8],
        media: ObliviousMedia,
        on_alive: impl FnOnce(&mut S),
    ) -> Result<Vec<u8>, H2Error> {
        let payload = match media {
            ObliviousMedia::Odoh => OBLIVIOUS,
            ObliviousMedia::Ohttp => OHTTP,
        };
        self.request(authority, path, Some(message), payload, true, on_alive)
            .map(|(body, _)| body)
    }

    /// GETs the key configurations at `path`: an Oblivious DoH target's ObliviousDoHConfigs or an
    /// Oblivious HTTP gateway's keys.
    pub fn key_configs(&mut self, authority: &str, path: &str) -> Result<Vec<u8>, H2Error> {
        self.request(authority, path, None, KEY_CONFIGS, false, |_| {})
            .map(|(body, _)| body)
    }

    /// POSTs `body`, or GETs without one, with a PING ahead of it if `probe`.
    fn request(
        &mut self,
        authority: &str,
        path: &str,
        body: Option<&[u8]>,
        payload: Payload,
        probe: bool,
        on_alive: impl FnOnce(&mut S),
    ) -> Result<(Vec<u8>, u32), H2Error> {
        if probe {
            self.conn.ping();
        }
        let stream = self.conn.request(authority, path, body, payload)?;
        self.response(stream, probe, on_alive)
    }

    /// Writes what the connection has queued. A write that fails leaves nothing to send again: the
    /// server may have taken part of a frame.
    fn send(&mut self) -> Result<(), H2Error> {
        let out = self.conn.output();
        if out.is_empty() {
            return Ok(());
        }
        let sent = self
            .stream
            .write_all(out)
            .and_then(|()| self.stream.flush());
        out.clear();
        sent.map_err(|_| H2Error::Io)
    }

    /// Reads frames until `stream`'s response ends, and runs `on_alive` once the server shows it is
    /// there: the response starts, or if `probe`, the PING sent ahead of the request is
    /// acknowledged. Answers what the server asks on the way, such as SETTINGS and PING, before
    /// each read.
    ///
    /// `H2Error::BadStatus` means the final status was not 200. Only that stream is reset, without
    /// reading the body, so the connection stays usable. The reset goes out at once, not with the
    /// next request: until it arrives the server keeps sending a body nobody reads.
    fn response(
        &mut self,
        stream: u32,
        probe: bool,
        on_alive: impl FnOnce(&mut S),
    ) -> Result<(Vec<u8>, u32), H2Error> {
        let mut on_alive = Some(on_alive);
        let mut ended = None;
        loop {
            self.send()?;
            if let Some(response) = ended {
                return answer(response);
            }
            let h = read_frame_into(&mut self.stream, &mut self.frame)?;
            let started = h.stream_id == stream
                && matches!(h.frame_type, frame_type::HEADERS | frame_type::DATA);
            self.conn.receive(h, &self.frame, |id, response| {
                if id == stream {
                    ended = Some(response);
                }
            })?;
            if started || (probe && !self.conn.awaits_ping()) {
                if let Some(alive) = on_alive.take() {
                    alive(&mut self.stream);
                }
            }
        }
    }
}

/// What the one request a blocking caller waits on comes to: the body and its age.
fn answer(response: H2Response) -> Result<(Vec<u8>, u32), H2Error> {
    match response {
        H2Response::Body { body, age } => Ok((body, age)),
        H2Response::Status(status) => Err(H2Error::BadStatus(status)),
        H2Response::NoRoom => Err(H2Error::NoRoom),
        H2Response::Refused => Err(H2Error::Refused),
        // The connection is replaced rather than trusted after its server reset a request.
        H2Response::Reset => Err(H2Error::Protocol),
    }
}

#[cfg(test)]
#[path = "../tests/unit/client.rs"]
mod tests;
