//! `TlsStream`: a connection and its socket as one `Read + Write`.

use std::io::{self, BufRead, Read, Write};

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

    pub fn client_auth_identity(&self) -> Option<&str> {
        self.conn.client_auth_identity()
    }

    pub fn verified_chain(&self) -> &[X509] {
        self.conn.verified_chain()
    }

    pub fn is_resumed(&self) -> bool {
        self.conn.is_resumed()
    }

    pub fn take_session(&mut self) -> Option<crate::session::TlsSession> {
        self.conn.take_session()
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
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let read = self.fill_buf()?.read(out)?;
        self.consume(read);
        Ok(read)
    }
}

impl<S: Read + Write> BufRead for TlsStream<S> {
    /// Nothing once the peer has sent close_notify.
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.rpos >= self.rbuf.len() {
            match self.conn.read_app(&mut self.inner) {
                Ok(data) => {
                    self.rbuf = data;
                    self.rpos = 0;
                }
                Err(TlsError::CloseNotify) => break,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(&self.rbuf[self.rpos..])
    }

    fn consume(&mut self, amount: usize) {
        self.rpos += amount;
    }
}

impl<S: Read + Write> Write for TlsStream<S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        self.conn.write_app(&mut self.inner, data)?;
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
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

    #[test]
    fn a_failed_wait_keeps_its_reason() {
        struct Stalled;
        impl Read for Stalled {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::TimedOut.into())
            }
        }
        impl Write for Stalled {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut stream = TlsStream::new(test_tls13_connection(), Stalled);
        let read = stream.read(&mut [0; 1]).unwrap_err();
        assert_eq!(read.kind(), io::ErrorKind::TimedOut);
        let written = stream.write(b"x").unwrap_err();
        assert_eq!(written.kind(), io::ErrorKind::BrokenPipe);
    }
}
