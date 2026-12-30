//! TCP connections that read and write only within an absolute deadline. A socket timeout gives a
//! peer that moves one byte at a time a fresh timeout for each, and holds the connection forever.
//! `start_connect` opens a connection without holding the thread for the handshake.

use std::borrow::Borrow;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::poll::{any_ready, AsSocket, Interest};
use crate::signal::Signal;

/// Once its server stops, a connection still answers the requests it receives, and closes after
/// this long without one. A client connecting just before the stop sends its query within it.
pub const DRAIN_IDLE: Duration = Duration::from_secs(1);

/// Connections still open this long after their server stopped are closed without waiting further.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(3);

/// TimedOut once the deadline has passed.
pub fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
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

/// Makes closing `stream` send a reset instead of a FIN, so this end keeps no TIME_WAIT. Data not
/// yet sent when it closes is dropped.
pub fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
    sys::reset_on_close(stream)
}

#[cfg(unix)]
mod sys {
    use std::io;
    use std::net::{SocketAddr, TcpStream};
    use std::os::fd::FromRawFd;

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
}

#[cfg(windows)]
mod sys {
    use std::io;
    use std::net::{SocketAddr, TcpStream};
    use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};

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
}

/// The deadline covers all work on the connection, not one read, until `set_deadline` moves it.
/// Past it reads and writes fail with TimedOut, and once the stop signal is raised with
/// ConnectionAborted, which `read_exact` and `write_all` do not retry.
pub struct DeadlineTcp<S = TcpStream> {
    /// Does not block.
    stream: S,
    /// Without one, waits as long as the peer takes.
    deadline: Option<Instant>,
    stop: Option<Arc<Signal>>,
}

impl DeadlineTcp {
    pub fn connect(
        addr: SocketAddr,
        deadline: impl Into<Option<Instant>>,
        stop: Option<Arc<Signal>>,
    ) -> io::Result<Self> {
        let source = match addr {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let connecting = Self {
            stream: start_connect(addr, source)?,
            deadline: deadline.into(),
            stop,
        };
        connecting.connected()
    }
}

impl<S: Borrow<TcpStream>> DeadlineTcp<S> {
    /// Over a connected stream.
    pub fn new(stream: S, deadline: impl Into<Option<Instant>>) -> io::Result<Self> {
        stream.borrow().set_nonblocking(true)?;
        Ok(Self {
            stream,
            deadline: deadline.into(),
            stop: None,
        })
    }

    /// Over a stream `start_connect` opened. Returns once it has connected.
    pub fn connecting(stream: S, deadline: impl Into<Option<Instant>>) -> io::Result<Self> {
        let connecting = Self {
            stream,
            deadline: deadline.into(),
            stop: None,
        };
        connecting.connected()
    }

    fn connected(self) -> io::Result<Self> {
        self.wait(Interest::Write)?;
        if connect_done(self.stream.borrow())? {
            Ok(self)
        } else {
            Err(io::ErrorKind::NotConnected.into())
        }
    }

    /// Ends reads and writes once `stop` is raised.
    pub fn stop_on(mut self, stop: Arc<Signal>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// For the next exchange after finishing one.
    pub fn set_deadline(&mut self, deadline: impl Into<Option<Instant>>) {
        self.deadline = deadline.into();
    }

    pub fn off_the_clock<T>(&mut self, work: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let done = work();
        if let Some(deadline) = &mut self.deadline {
            *deadline += started.elapsed();
        }
        done
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// The time left, or why there is none.
    fn left(&self) -> io::Result<Duration> {
        if self.stop.as_ref().is_some_and(|stop| stop.is_raised()) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.deadline.map_or(Ok(Duration::MAX), time_left)
    }

    fn wait(&self, interest: Interest) -> io::Result<()> {
        let stream = (self.stream.borrow() as &dyn AsSocket, interest);
        let stop = match &self.stop {
            Some(stop) => Some((stop.socket()?, Interest::Read)),
            None => None,
        };
        while !any_ready([Some(stream), stop].into_iter().flatten(), self.left()?)? {}
        self.left().map(drop)
    }

    fn once_ready(
        &self,
        interest: Interest,
        mut call: impl FnMut(&TcpStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            self.left()?;
            match call(self.stream.borrow()) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => self.wait(interest)?,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }
}

impl<S: Borrow<TcpStream>> Read for DeadlineTcp<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.once_ready(Interest::Read, |mut stream| stream.read(buf))
    }
}

impl<S: Borrow<TcpStream>> Write for DeadlineTcp<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.once_ready(Interest::Write, |mut stream| stream.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/tcp.rs"]
mod tests;
