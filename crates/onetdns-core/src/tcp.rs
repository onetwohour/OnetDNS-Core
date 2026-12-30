//! TCP connections that read and write only within an absolute deadline. A fixed socket timeout
//! lets a peer sending one byte at a time get a fresh timeout on every read and hold the connection
//! forever, so each read sets the time left until the deadline. A send timeout cannot bound a
//! write even so: BSD restarts it on every wait inside one send, so a peer reading a little at a
//! time keeps a large write going. Writes go through `send_by` instead. A connection watching
//! stop flags checks them every STOP_POLL while waiting, so stopping the server does not wait for
//! the deadline. `start_connect` opens a connection without holding the thread for the handshake.

use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A stopped connection closes within this. Shorter means more wakeups per waiting connection.
pub const STOP_POLL: Duration = Duration::from_millis(250);

/// Once its server stops, a connection still answers the requests it receives, and closes after
/// this long without one. A client connecting just before the stop sends its query within it.
pub const DRAIN_IDLE: Duration = Duration::from_secs(1);

/// Connections still open this long after their server stopped are closed without waiting further.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(3);

pub trait SocketTimeouts {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    /// [`send_by`] on the socket under any wrapping.
    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> io::Result<usize>;
}

impl SocketTimeouts for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> io::Result<usize> {
        send_by(self, bufs, deadline)
    }
}

/// TimedOut once the deadline has passed.
pub fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

/// Sends what the socket takes of `bufs`, waiting for room until `deadline`. TimedOut once the
/// deadline has passed, even with room to spare.
pub fn send_by(stream: &TcpStream, bufs: &[IoSlice<'_>], deadline: Instant) -> io::Result<usize> {
    sys::send_by(stream, bufs, deadline)
}

/// A socket whose writes each end by one deadline, however slowly the peer reads.
pub struct WriteBy<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
    stop: Option<&'a AtomicBool>,
}

impl<'a> WriteBy<'a> {
    pub fn new(stream: &'a TcpStream, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            stop: None,
        }
    }

    /// Ends a write with ConnectionAborted once `flag` is set, checked every STOP_POLL.
    pub fn stop_on(mut self, flag: &'a AtomicBool) -> Self {
        self.stop = Some(flag);
        self
    }

    fn send(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let Some(stop) = self.stop else {
            return send_by(self.stream, bufs, self.deadline);
        };
        loop {
            if stop.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let slice = self.deadline.min(Instant::now() + STOP_POLL);
            match send_by(self.stream, bufs, slice) {
                Err(error)
                    if error.kind() == io::ErrorKind::TimedOut
                        && Instant::now() < self.deadline => {}
                result => return result,
            }
        }
    }
}

impl Write for WriteBy<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.send(&[IoSlice::new(buf)])
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.send(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Starts connecting to `addr` and returns at once with a non-blocking socket that child processes
/// do not inherit. The socket turns writable when the connect ends; `connect_done` then tells how.
/// `source` picks the source address, unless it is unspecified.
pub fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<TcpStream> {
    sys::start_connect(addr, source)
}

/// True once the connect `start_connect` began has succeeded, false while it is in progress.
pub fn connect_done(stream: &TcpStream) -> io::Result<bool> {
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    match stream.peer_addr() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(false),
        Err(error) => Err(error),
    }
}

/// Like `start_connect`, waiting up to `timeout` for the connect; the stream it returns blocks.
pub(crate) fn connect_from(
    addr: SocketAddr,
    source: SocketAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let stream = start_connect(addr, source)?;
    if timeout.is_zero() || !crate::poll::writable(&stream, timeout)? {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TCP connect timed out",
        ));
    }
    if !connect_done(&stream)? {
        return Err(io::ErrorKind::NotConnected.into());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// Makes closing `stream` send a reset instead of a FIN, so this end keeps no TIME_WAIT. Data not
/// yet sent when it closes is dropped.
pub fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
    sys::reset_on_close(stream)
}

#[cfg(unix)]
mod sys {
    use std::io::{self, IoSlice};
    use std::net::{SocketAddr, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::time::Instant;

    use crate::posix;

    pub(super) fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<TcpStream> {
        let family = if addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let kind = libc::SOCK_STREAM;
        // SAFETY: every argument is a plain value.
        let fd = unsafe { libc::socket(family, kind, 0) };
        posix::check(fd)?;
        // SAFETY: the socket was just opened and nothing else owns it; `stream` closes it.
        let stream = unsafe { TcpStream::from_raw_fd(fd) };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            // SAFETY: a live socket.
            posix::check(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
            stream.set_nonblocking(true)?;
        }
        #[cfg(target_vendor = "apple")]
        posix::set_option(&stream, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1)?;
        if !source.ip().is_unspecified() {
            // Connect picks the port then and can share it across servers, so ports last longer.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if source.port() == 0 {
                let _ =
                    posix::set_option(&stream, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1);
            }
            posix::bind(&stream, source)?;
        }
        match posix::connect(&stream, addr) {
            Err(error)
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::EINPROGRESS) | Some(libc::EINTR)
                ) =>
            {
                Err(error)
            }
            _ => Ok(stream),
        }
    }

    pub(super) fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
        posix::reset_on_close(stream)
    }

    /// macOS has no MSG_NOSIGNAL. The Rust runtime ignores SIGPIPE, so a closed peer is an EPIPE
    /// error there too.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT;

    /// The send never waits, so only the poll does, and only until the deadline.
    pub(super) fn send_by(
        stream: &TcpStream,
        bufs: &[IoSlice<'_>],
        deadline: Instant,
    ) -> io::Result<usize> {
        // SAFETY: All-zero bits are a valid initial msghdr.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        // IoSlice has the layout of iovec, and sendmsg only reads through the pointer.
        message.msg_iov = bufs.as_ptr().cast_mut().cast();
        message.msg_iovlen = bufs.len() as _;
        loop {
            let left = super::time_left(deadline)?;
            // SAFETY: `message` points at `bufs`, which outlive the call.
            let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const message, SEND_FLAGS) };
            if let Ok(sent) = usize::try_from(sent) {
                return Ok(sent);
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock => {
                    if !crate::poll::writable(stream, left)? {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
                _ => return Err(error),
            }
        }
    }
}

#[cfg(windows)]
mod sys {
    use std::io::{self, IoSlice, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
    use std::time::Instant;

    use crate::winsock;

    const WSAEWOULDBLOCK: i32 = 10035;

    pub(super) fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<TcpStream> {
        let handle = winsock::open(&addr, winsock::SOCK_STREAM, winsock::IPPROTO_TCP)?;
        // SAFETY: the socket was just opened and has no other owner; `stream` closes it.
        let stream = unsafe { TcpStream::from_raw_socket(handle as RawSocket) };
        stream.set_nonblocking(true)?;
        if !source.ip().is_unspecified() {
            winsock::bind(handle, source)?;
        }
        match winsock::connect(handle, addr) {
            Err(error) if error.raw_os_error() != Some(WSAEWOULDBLOCK) => Err(error),
            _ => Ok(stream),
        }
    }

    pub(super) fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
        winsock::reset_on_close(stream.as_raw_socket() as usize)
    }

    /// Windows times out a blocking send as a whole, not each wait inside it.
    pub(super) fn send_by(
        mut stream: &TcpStream,
        bufs: &[IoSlice<'_>],
        deadline: Instant,
    ) -> io::Result<usize> {
        stream.set_write_timeout(Some(super::time_left(deadline)?))?;
        stream.write_vectored(bufs)
    }
}

/// The deadline covers all work on the connection, not one read, until set_deadline moves it or a
/// request awaited with await_request starts arriving. Past it, reads and writes fail with
/// TimedOut; once a stop flag is set, with ConnectionAborted. With no flag to watch, the whole
/// remaining time goes into one wait.
pub struct DeadlineTcp<S = TcpStream> {
    stream: S,
    deadline: Instant,
    /// Any set flag ends pending reads and writes.
    stop: Vec<Arc<AtomicBool>>,
    drain: Option<Arc<AtomicBool>>,
    /// Whether anything was read since the deadline was last set.
    received: bool,
    /// When the deadline was last set.
    since: Instant,
    /// While waiting for a request: the time it has from its first byte.
    request: Option<Duration>,
}

impl DeadlineTcp {
    pub fn connect(addr: SocketAddr, deadline: Instant) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, time_left(deadline)?)?;
        Ok(Self::new(stream, deadline))
    }
}

impl<S> DeadlineTcp<S> {
    pub fn new(stream: S, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            stop: Vec::new(),
            drain: None,
            received: false,
            since: Instant::now(),
            request: None,
        }
    }

    /// Adds another stop flag; a connection can watch several, such as the server's and its
    /// listener's.
    pub fn stop_on(mut self, flag: Arc<AtomicBool>) -> Self {
        self.stop.push(flag);
        self
    }

    /// Once `flag` is set, a read that has received nothing since the deadline was last set ends
    /// DRAIN_IDLE after that, as if the deadline had passed there. A request that has started
    /// arriving is read under the deadline, and writes keep it too, so a closing message still
    /// goes out.
    pub fn drain_on(mut self, flag: Arc<AtomicBool>) -> Self {
        self.drain = Some(flag);
        self
    }

    /// For the next exchange after finishing one.
    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
        self.received = false;
        self.since = Instant::now();
        self.request = None;
    }

    /// For waiting on the next request after finishing one: the connection may stay idle until
    /// `idle_until`, which a server advertises to clients, and the request has `request` from its
    /// first byte.
    pub fn await_request(&mut self, idle_until: Instant, request: Duration) {
        self.set_deadline(idle_until);
        self.request = Some(request);
    }

    /// Whether the deadline passed with nothing read since it was set. With the deadline set to
    /// wait for the next request, that is a connection that went idle; a peer that stalls
    /// mid-request sent something, so it does not count.
    pub fn idle_expired(&self) -> bool {
        !self.received && Instant::now() >= self.read_deadline()
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Drops the deadline and stop flags.
    pub fn into_inner(self) -> S {
        self.stream
    }

    fn stopped(&self) -> bool {
        self.stop.iter().any(|flag| flag.load(Ordering::Relaxed))
    }

    fn read_deadline(&self) -> Instant {
        match &self.drain {
            Some(flag) if !self.received && flag.load(Ordering::Relaxed) => {
                self.deadline.min(self.since + DRAIN_IDLE)
            }
            _ => self.deadline,
        }
    }

    fn watching(&self) -> bool {
        !self.stop.is_empty() || self.drain.is_some()
    }
}

impl<S: SocketTimeouts> DeadlineTcp<S> {
    /// Timeout for this wait; an error if stopped or past `deadline`.
    fn wait(&self, deadline: Instant) -> io::Result<Duration> {
        if self.stopped() {
            // read_exact and write_all retry Interrupted forever, so stopping reports an error that
            // ends them.
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let left = time_left(deadline)?;
        Ok(if self.watching() {
            left.min(STOP_POLL)
        } else {
            left
        })
    }
}

/// The next wait reports a passed deadline or a stop, so neither depends on how this one ended.
fn waits_again(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

impl<S: Read + SocketTimeouts> Read for DeadlineTcp<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let wait = self.wait(self.read_deadline())?;
            self.stream.set_read_timeout(Some(wait))?;
            match self.stream.read(buf) {
                Err(error) if waits_again(&error) => {}
                result => {
                    if matches!(result, Ok(n) if n > 0) {
                        if let Some(request) = self.request.take() {
                            self.deadline = Instant::now() + request;
                        }
                        self.received = true;
                    }
                    return result;
                }
            }
        }
    }
}

impl<S: Write + SocketTimeouts> Write for DeadlineTcp<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let wait = self.wait(self.deadline)?;
            match self
                .stream
                .send_by(&[IoSlice::new(buf)], Instant::now() + wait)
            {
                Err(error) if waits_again(&error) => {}
                result => return result,
            }
        }
    }

    /// No timeout: TCP flush does not wait, and writes enforce the deadline.
    fn flush(&mut self) -> io::Result<()> {
        if self.stopped() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.stream.flush()
    }
}

#[cfg(test)]
#[path = "../tests/unit/tcp.rs"]
mod tests;
