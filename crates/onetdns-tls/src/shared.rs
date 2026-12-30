//! One TLS connection read by one thread while another writes, over a socket handle both share.

use std::io::{Read, Write};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::conn::TlsConnection;
use crate::record::RecordReader;
use crate::TlsError;

/// Clones share the connection. The record keys are locked only while a record is opened or
/// written, never while waiting for the peer, so a reader blocked on the socket does not hold up a
/// writer. A read that times out keeps the part of a record that arrived.
pub struct SharedTlsStream<S> {
    io: S,
    conn: Arc<Mutex<TlsConnection>>,
    received: Arc<Mutex<Received>>,
}

#[derive(Default)]
struct Received {
    records: RecordReader,
    plain: Vec<u8>,
    pos: usize,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl<S: Clone> Clone for SharedTlsStream<S> {
    fn clone(&self) -> Self {
        Self {
            io: self.io.clone(),
            conn: self.conn.clone(),
            received: self.received.clone(),
        }
    }
}

impl<S> SharedTlsStream<S> {
    /// `pending` is ciphertext the handshake left unread.
    pub fn new(conn: TlsConnection, io: S, pending: &[u8]) -> Self {
        let mut records = RecordReader::new();
        records.feed(pending);
        Self {
            io,
            conn: Arc::new(Mutex::new(conn)),
            received: Arc::new(Mutex::new(Received {
                records,
                ..Received::default()
            })),
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }
}

impl<S: Write> SharedTlsStream<S> {
    /// RFC 8446 requires it before closing the write side, or the peer sees a truncation.
    pub fn send_close_notify(&mut self) -> std::io::Result<()> {
        Ok(lock(&self.conn).send_close_notify(&mut self.io)?)
    }
}

impl<S: Read + Write> Read for SharedTlsStream<S> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut received = lock(&self.received);
        let Received {
            records,
            plain,
            pos,
        } = &mut *received;
        if *pos < plain.len() {
            let n = (&plain[*pos..]).read(out)?;
            *pos += n;
            return Ok(n);
        }
        loop {
            let opened = match records.next_record() {
                Ok(Some(record)) => lock(&self.conn).open(record),
                Ok(None) => {
                    let mut chunk = [0u8; 8192];
                    let n = self.io.read(&mut chunk)?;
                    if n == 0 {
                        return Err(TlsError::Eof.into());
                    }
                    records.feed(&chunk[..n]);
                    continue;
                }
                Err(error) => Err(error),
            };
            match opened {
                Ok(Some(data)) => {
                    let n = (&*data).read(out)?;
                    plain.clear();
                    plain.extend_from_slice(&data[n..]);
                    *pos = 0;
                    return Ok(n);
                }
                Ok(None) => {}
                Err(TlsError::CloseNotify) => return Ok(0),
                Err(error) => {
                    lock(&self.conn).abort(&mut self.io, &error);
                    return Err(error.into());
                }
            }
        }
    }
}

impl<S: Write> Write for SharedTlsStream<S> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        lock(&self.conn).write_app(&mut self.io, data)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.io.flush()
    }
}

#[cfg(test)]
#[path = "../tests/unit/shared.rs"]
mod tests;
