use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;

/// A stream too full to take a wake has others to deliver.
pub struct Waker {
    reader: UnixStream,
    writer: UnixStream,
}

impl Waker {
    pub fn new() -> io::Result<Self> {
        let (reader, writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        Ok(Self { reader, writer })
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

impl AsFd for Waker {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.reader.as_fd()
    }
}
