use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;

use super::AsSocket;

/// Ends the wait of a thread that watches its socket. An eventfd: one descriptor, and no wake is
/// lost, since the count it keeps is readable until `clear`.
pub struct Waker(File);

impl Waker {
    pub fn new() -> io::Result<Self> {
        // SAFETY: both arguments are plain values.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        crate::posix::check(fd)?;
        // SAFETY: the descriptor was just opened and nothing else owns it.
        Ok(Self(unsafe { File::from_raw_fd(fd) }))
    }

    /// Readable once woken, until `clear`.
    pub fn socket(&self) -> &impl AsSocket {
        &self.0
    }

    /// Only writes, so a signal handler may call it.
    pub fn wake(&self) {
        let _ = (&self.0).write(&1u64.to_ne_bytes());
    }

    pub fn clear(&self) {
        let _ = (&self.0).read(&mut [0; 8]);
    }
}
