//! `TlsStream`: a connection and its socket as one `Read + Write`.

use std::io::{Read, Write};

use super::TlsConnection;
use crate::x509::X509;
use crate::TlsError;

pub struct TlsStream<S> {
    conn: TlsConnection,
    inner: S,
    /// Read position in `rbuf`.
    rbuf: Vec<u8>,
    rpos: usize,
}

impl<S: Read + Write> TlsStream<S> {
    pub fn new(conn: TlsConnection, inner: S) -> Self {
        TlsStream {
            conn,
            inner,
            rbuf: Vec::new(),
            rpos: 0,
        }
    }

    pub fn alpn(&self) -> Option<&[u8]> {
        self.conn.alpn()
    }

    pub fn client_authenticated(&self) -> bool {
        self.conn.client_authenticated()
    }

    pub fn client_auth_identity(&self) -> Option<&str> {
        self.conn.client_auth_identity()
    }

    pub fn verified_chain(&self) -> &[X509] {
        self.conn.verified_chain()
    }

    pub fn is_resumed(&self) -> bool {
        self.conn.is_resumed()
    }

    pub fn take_sessions(&mut self) -> Vec<crate::session::TlsSession> {
        self.conn.take_sessions()
    }

    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// Splits into the connection, the transport and decrypted bytes not yet read. Records are read
    /// whole, so no partial ciphertext is left behind.
    pub fn into_parts(self) -> (TlsConnection, S, Vec<u8>) {
        let unread = self.rbuf[self.rpos..].to_vec();
        (self.conn, self.inner, unread)
    }
}

impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.rpos >= self.rbuf.len() {
            match self.conn.read_app(&mut self.inner) {
                Ok(data) if !data.is_empty() => {
                    self.rbuf = data;
                    self.rpos = 0;
                }
                Ok(_) => continue,
                Err(TlsError::CloseNotify) => return Ok(0),
                Err(TlsError::Eof) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        TlsError::Eof.to_string(),
                    ))
                }
                Err(error) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        error.to_string(),
                    ))
                }
            }
        }
        let n = (self.rbuf.len() - self.rpos).min(out.len());
        out[..n].copy_from_slice(&self.rbuf[self.rpos..self.rpos + n]);
        self.rpos += n;
        Ok(n)
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.conn
            .write_app(&mut self.inner, data)
            .map_err(|_| std::io::Error::other("Could not write TLS data"))?;
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::testing::{test_tls13_connection, NoIo};

    #[test]
    fn tls_stream_empty_io_is_side_effect_free() {
        let mut stream = TlsStream::new(test_tls13_connection(), NoIo);
        assert_eq!(stream.read(&mut []).unwrap(), 0);
        assert_eq!(stream.write(&[]).unwrap(), 0);
    }
}
