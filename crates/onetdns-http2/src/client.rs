mod connection;

use std::io::{Read, Write};

use crate::frame::frame_type;
use crate::wire::read_frame_into;
use crate::H2Error;
pub use connection::{H2Connection, H2Response};
use connection::{Payload, KEY_CONFIGS, OBLIVIOUS, OHTTP};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObliviousMedia {
    Odoh,
    Ohttp,
}

pub struct H2Client<S> {
    stream: S,
    conn: H2Connection,
    frame: Vec<u8>,
}

impl<S: Read + Write> H2Client<S> {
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

    pub fn query(
        &mut self,
        authority: &str,
        path: &str,
        dns_wire: &[u8],
    ) -> Result<(Vec<u8>, u32), H2Error> {
        let stream = self.conn.query(authority, path, dns_wire)?;
        self.response(stream, false, |_| {})
    }

    /// A server acknowledges a PING before it works on the query, so silence means it is gone.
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

    /// A 401 tells an ODoH client that its key is stale.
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

    pub fn key_configs(&mut self, authority: &str, path: &str) -> Result<Vec<u8>, H2Error> {
        self.request(authority, path, None, KEY_CONFIGS, false, |_| {})
            .map(|(body, _)| body)
    }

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

    /// A write that failed may have sent part of a frame, so nothing is sent again.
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

    /// The reset goes out at once, or the server keeps sending a body nobody reads.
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
