use std::io::{self, Read, Write};

use super::{pipe, AsSocket, Pipe};

/// Ends the wait of a thread that watches its socket. No wake is lost: a stream delivers it, and
/// one too full to take it has others to deliver.
pub struct Waker {
    reader: Pipe,
    writer: Pipe,
}

impl Waker {
    pub fn new() -> io::Result<Self> {
        let (reader, writer) = pipe()?;
        reader.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        Ok(Self { reader, writer })
    }

    /// Readable once woken, until `clear`.
    pub fn socket(&self) -> &impl AsSocket {
        &self.reader
    }

    /// Only writes, so a signal handler may call it.
    pub fn wake(&self) {
        let _ = (&self.writer).write(&[0]);
    }

    pub fn clear(&self) {
        let mut wakes = [0; 64];
        while (&self.reader)
            .read(&mut wakes)
            .is_ok_and(|read| read == wakes.len())
        {}
    }
}
