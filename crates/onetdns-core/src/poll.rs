use std::io;
use std::time::Duration;

#[cfg(windows)]
mod afd;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod event;
#[cfg(windows)]
mod event_object;
mod mailbox;
#[cfg(windows)]
mod port;
#[cfg(unix)]
mod queue;
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
mod stream;
#[cfg(windows)]
pub use afd::any_ready;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use event::Waker;
#[cfg(windows)]
pub use event_object::Waker;
pub use mailbox::Mailbox;
#[cfg(windows)]
pub use port::{Poller, Watch};
#[cfg(unix)]
pub use queue::{any_ready, Poller, Watch};
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
pub use stream::Waker;

#[cfg(unix)]
pub use std::os::fd::{AsFd as Pollable, RawFd as Handle};
#[cfg(windows)]
pub use std::os::windows::io::RawSocket as Handle;

#[cfg(windows)]
pub trait Pollable {
    fn target(&self) -> Target;
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Socket(Handle),
    Event(usize),
}

#[cfg(windows)]
impl<S: std::os::windows::io::AsSocket + ?Sized> Pollable for S {
    fn target(&self) -> Target {
        use std::os::windows::io::AsRawSocket;
        Target::Socket(self.as_socket().as_raw_socket())
    }
}

/// Another socket may get it once this one closes.
#[cfg(unix)]
pub fn handle(source: &(impl Pollable + ?Sized)) -> Handle {
    use std::os::fd::AsRawFd;
    source.as_fd().as_raw_fd()
}

#[cfg(windows)]
pub fn handle(source: &(impl Pollable + ?Sized)) -> Handle {
    match source.target() {
        Target::Socket(socket) => socket,
        Target::Event(event) => event as Handle,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub socket: Handle,
    pub tag: u32,
}

/// The most events of one call, which adds a sixty-fourth to the calls they cost anyway.
pub const EVENTS: usize = 64;

/// Set for whoever waits on a poller, clear for a reactor that shares it.
pub const WAITER: u32 = 1 << (u32::BITS - 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interest {
    Read,
    Write,
}

pub const MAX_WATCHED: usize = 8;

/// Leaves the socket's options alone, which a process it was handed to shares.
pub fn readable(source: &dyn Pollable, timeout: Duration) -> io::Result<bool> {
    any_ready([(source, Interest::Read)], timeout)
}

#[cfg(windows)]
const INFINITE: u32 = u32::MAX;

/// Rounds up, so a short timeout does not become a poll that never waits.
pub fn poll_millis(timeout: Duration) -> i32 {
    i32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX)
}

#[cfg(test)]
#[path = "../tests/unit/poll.rs"]
mod tests;
