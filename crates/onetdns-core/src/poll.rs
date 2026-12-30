use std::io;
use std::time::{Duration, Instant};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod event;
#[cfg(windows)]
mod list;
#[cfg(unix)]
mod queue;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod stream;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use event::Waker;
#[cfg(windows)]
pub use list::{Poller, Watch};
#[cfg(unix)]
pub use queue::{Poller, Watch};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub use stream::Waker;

#[cfg(unix)]
type Entry = libc::pollfd;

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
    fd: usize,
    events: i16,
    revents: i16,
}

#[cfg(windows)]
const POLLRDNORM: i16 = 0x0100;
#[cfg(windows)]
const POLLWRNORM: i16 = 0x0010;

/// An error state, which ends a wait whatever the socket was watched for; the next call reports it.
#[cfg(unix)]
const FAILED: i16 = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
#[cfg(windows)]
const FAILED: i16 = 0x0001 | 0x0002 | 0x0004;

#[cfg(windows)]
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAPoll(fds: *mut Entry, count: u32, timeout_ms: i32) -> i32;
}

#[cfg(unix)]
pub use std::os::fd::{AsFd as AsSocket, RawFd as Handle};
#[cfg(windows)]
pub use std::os::windows::io::{AsSocket, RawSocket as Handle};

/// The number the OS knows an open socket by. Another may get it once the socket closes.
#[cfg(unix)]
pub fn handle(socket: &(impl AsSocket + ?Sized)) -> Handle {
    use std::os::fd::AsRawFd;
    socket.as_fd().as_raw_fd()
}

#[cfg(windows)]
pub fn handle(socket: &(impl AsSocket + ?Sized)) -> Handle {
    use std::os::windows::io::AsRawSocket;
    socket.as_socket().as_raw_socket()
}

/// A socket that is ready, or failed, and the tag it is watched with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub socket: Handle,
    pub tag: u32,
}

/// Set in the tags of whoever waits on a poller, and clear in those of a reactor that shares it.
pub const WAITER: u32 = 1 << (u32::BITS - 1);

/// What a wait watches a socket for. An error state ends the wait either way, and so does the end
/// of a connect one for room to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interest {
    Read,
    Write,
}

#[cfg(unix)]
fn entry(fd: Handle, interest: Interest) -> Entry {
    libc::pollfd {
        fd,
        events: match interest {
            Interest::Read => libc::POLLIN,
            Interest::Write => libc::POLLOUT,
        },
        revents: 0,
    }
}

#[cfg(windows)]
fn entry(socket: Handle, interest: Interest) -> Entry {
    Entry {
        fd: socket as usize,
        events: match interest {
            Interest::Read => POLLRDNORM,
            Interest::Write => POLLWRNORM,
        },
        revents: 0,
    }
}

fn watch(socket: &(impl AsSocket + ?Sized), interest: Interest) -> Entry {
    entry(handle(socket), interest)
}

/// How many entries became ready in time.
fn poll(entries: &mut [Entry], timeout: Duration) -> io::Result<usize> {
    if entries.is_empty() {
        std::thread::sleep(timeout);
        return Ok(0);
    }
    let started = Instant::now();
    let mut millis = poll_millis(timeout);
    loop {
        // SAFETY: the entries are borrowed for the whole call and hold plain descriptor numbers.
        #[cfg(unix)]
        let ready =
            unsafe { libc::poll(entries.as_mut_ptr(), entries.len() as libc::nfds_t, millis) };
        // SAFETY: as above.
        #[cfg(windows)]
        let ready = unsafe { WSAPoll(entries.as_mut_ptr(), entries.len() as u32, millis) };
        if let Ok(ready) = usize::try_from(ready) {
            return Ok(ready);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        millis = poll_millis(timeout.saturating_sub(started.elapsed()));
    }
}

/// Returns true when the socket became readable in time. An error state counts as readable; the
/// call that follows reports it.
///
/// Unlike a receive timeout or a non-blocking socket, waiting this way leaves the socket's options
/// alone. A listening socket handed to another process shares those options with it.
#[cfg(unix)]
pub fn readable(socket: &impl std::os::fd::AsRawFd, timeout: Duration) -> io::Result<bool> {
    poll(&mut [entry(socket.as_raw_fd(), Interest::Read)], timeout).map(|ready| ready > 0)
}

#[cfg(windows)]
pub fn readable(
    socket: &impl std::os::windows::io::AsRawSocket,
    timeout: Duration,
) -> io::Result<bool> {
    poll(
        &mut [entry(socket.as_raw_socket(), Interest::Read)],
        timeout,
    )
    .map(|ready| ready > 0)
}

/// Sockets `any_ready` watches at most.
pub const MAX_WATCHED: usize = 8;

/// Like `readable`, for several sockets at once, each watched for its own interest: true when any
/// became ready in time.
pub fn any_ready<'a>(
    sockets: impl IntoIterator<Item = (&'a dyn AsSocket, Interest)>,
    timeout: Duration,
) -> io::Result<bool> {
    let mut entries = [Entry {
        fd: 0 as _,
        events: 0,
        revents: 0,
    }; MAX_WATCHED];
    let mut count = 0;
    for (socket, interest) in sockets {
        *entries.get_mut(count).ok_or(io::ErrorKind::InvalidInput)? = watch(socket, interest);
        count += 1;
    }
    poll(&mut entries[..count], timeout).map(|ready| ready > 0)
}

/// Waits on any number of sockets. It keeps its buffer between waits, so a wait allocates nothing
/// once the set has been as large before.
#[derive(Default)]
pub struct PollSet {
    entries: Vec<Entry>,
}

impl PollSet {
    /// Waits until one of `sockets` is ready for what it is watched for, or `timeout` passes.
    /// `ready(i)` then tells whether the `i`th was; an error state counts as ready. An error comes
    /// after a pause, so a loop may go on at once.
    pub fn wait<'a>(
        &mut self,
        sockets: impl IntoIterator<Item = (&'a dyn AsSocket, Interest)>,
        timeout: Duration,
    ) -> io::Result<()> {
        self.entries.clear();
        self.entries.extend(
            sockets
                .into_iter()
                .map(|(socket, interest)| watch(socket, interest)),
        );
        let result = poll(&mut self.entries, timeout);
        if result.is_err() {
            self.entries.clear();
            // The OS lacks what an accept fails for want of, so a loop pauses as long.
            std::thread::sleep(timeout.min(crate::listen::ACCEPT_RETRY));
        }
        result.map(drop)
    }

    pub fn ready(&self, index: usize) -> bool {
        self.entries
            .get(index)
            .is_some_and(|entry| entry.revents & (entry.events | FAILED) != 0)
    }
}

/// Spacing between the waits of a `PacedPoll`, per socket the last one watched: ten times what a
/// wait costs a socket on the slowest platform, WSAPoll, so waiting takes under a tenth of the
/// loop's time.
const PACE_PER_SOCKET: Duration = Duration::from_micros(4);

/// A `PollSet` for a loop that watches every connection it serves. Each byte a peer sends can wake
/// such a loop, and each wait costs time in proportion to the sockets it watches, so a wait starts
/// no sooner than `PACE_PER_SOCKET` a socket after the previous one began; what arrives meanwhile
/// is handled after the next. Every socket counts as ready after a wait the OS refused, so the loop
/// tries each without blocking.
#[derive(Default)]
pub struct PacedPoll {
    set: PollSet,
    /// When the last wait began, and how many sockets it watched.
    last: Option<(Instant, u32)>,
    failed: bool,
}

impl PacedPoll {
    /// Returns the error of a wait the OS refused, for the caller to record.
    pub fn wait<'a>(
        &mut self,
        sockets: impl IntoIterator<Item = (&'a dyn AsSocket, Interest)>,
        timeout: Duration,
    ) -> io::Result<()> {
        if let Some((began, watched)) = self.last {
            let due = began + PACE_PER_SOCKET * watched;
            let now = Instant::now();
            if due > now {
                std::thread::sleep(due - now);
            }
        }
        let began = Instant::now();
        let result = self.set.wait(sockets, timeout);
        let watched = u32::try_from(self.set.entries.len()).unwrap_or(u32::MAX);
        self.last = Some((began, watched));
        self.failed = result.is_err();
        result
    }

    pub fn ready(&self, index: usize) -> bool {
        self.failed || self.set.ready(index)
    }
}

#[cfg(unix)]
pub type Pipe = std::os::unix::net::UnixStream;
#[cfg(windows)]
pub type Pipe = std::net::TcpStream;

/// The ends of a stream within the process. Each is readable once the other has written or closed.
#[cfg(unix)]
pub fn pipe() -> io::Result<(Pipe, Pipe)> {
    Pipe::pair()
}

#[cfg(windows)]
pub fn pipe() -> io::Result<(Pipe, Pipe)> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let writer = Pipe::connect(listener.local_addr()?)?;
    writer.set_nodelay(true)?;
    let from = writer.local_addr()?;
    loop {
        // Any process on the machine can connect here first.
        let (reader, peer) = listener.accept()?;
        if peer == from {
            return Ok((reader, writer));
        }
    }
}

/// Rounds up, so a short timeout does not become a zero-length poll that never waits.
pub fn poll_millis(timeout: Duration) -> i32 {
    i32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX)
}

#[cfg(test)]
#[path = "../tests/unit/poll.rs"]
mod tests;
