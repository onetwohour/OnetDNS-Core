mod connection;
mod requests;
mod response;

use std::io::{Read, Write};

use crate::wire::read_frame_into;
use crate::H2Error;

pub use crate::media::ObliviousMedia;
pub use connection::H2Connection;
pub use response::{After, Awaited, HttpResponse, Payload, ResponseHead};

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

    pub fn key_configs(&mut self, authority: &str, path: &str) -> Result<Vec<u8>, H2Error> {
        self.request(authority, path, None, Payload::KeyConfigs)
    }

    fn request(
        &mut self,
        authority: &str,
        path: &str,
        body: Option<&[u8]>,
        payload: Payload,
    ) -> Result<Vec<u8>, H2Error> {
        let stream = self.conn.request(authority, path, body, payload)?;
        self.response(stream)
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
    fn response(&mut self, stream: u32) -> Result<Vec<u8>, H2Error> {
        let mut ended = None;
        loop {
            self.send()?;
            if let Some(response) = ended {
                return answer(response);
            }
            let header = read_frame_into(&mut self.stream, &mut self.frame)?;
            self.conn.receive(header, &self.frame, |id, response| {
                if id == stream {
                    ended = Some(response);
                }
            })?;
        }
    }
}

fn answer(response: HttpResponse) -> Result<Vec<u8>, H2Error> {
    match response {
        HttpResponse::Body { body, .. } => Ok(body),
        HttpResponse::NoRoom => Err(H2Error::NoRoom),
        HttpResponse::Refused => Err(H2Error::Refused),
        HttpResponse::Status(200) | HttpResponse::Reset => Err(H2Error::Protocol),
        HttpResponse::Status(status) => Err(H2Error::BadStatus(status)),
    }
}

#[cfg(test)]
#[path = "../tests/unit/client.rs"]
mod tests;
