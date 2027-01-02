//! A socket timeout alone would give a peer that sends single bytes a fresh one for each.

use std::borrow::Borrow;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::poll::{any_ready, Interest, Pollable};
use crate::signal::Signal;

/// A client connecting just before the stop sends its query within it.
pub const DRAIN_IDLE: Duration = Duration::from_secs(1);

pub const DRAIN_LIMIT: Duration = Duration::from_secs(3);

/// RFC 6298 waits this long for an answer before it has measured a round trip.
pub const INITIAL_TIMEOUT: Duration = Duration::from_secs(1);

/// RFC 9293 suspects a path after three retransmissions, each waiting twice as long.
pub const SUSPECT_AFTER: Duration = INITIAL_TIMEOUT.saturating_mul(1 + 2 + 4 + 8);

/// RFC 9293 gives a silent connection at least this long.
pub const GIVE_UP_AFTER: Duration = Duration::from_secs(100);

pub fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

/// The socket turns writable when the connect ends.
pub fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<TcpStream> {
    sys::start_connect(addr, source)
}

pub fn connect_done(stream: &TcpStream) -> io::Result<bool> {
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    match sys::is_connected(stream) {
        Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(false),
        connected => connected,
    }
}

/// Keeps no TIME_WAIT; unsent data is dropped.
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

    pub(super) fn is_connected(stream: &TcpStream) -> io::Result<bool> {
        stream.peer_addr().map(|_| true)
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

    /// Windows gives the peer's address while the connect is still under way.
    pub(super) fn is_connected(stream: &TcpStream) -> io::Result<bool> {
        let socket = stream.as_raw_socket() as usize;
        let seconds = winsock::get_option(socket, winsock::SOL_SOCKET, winsock::SO_CONNECT_TIME)?;
        Ok(seconds != u32::MAX)
    }

    pub(super) fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
        winsock::reset_on_close(stream.as_raw_socket() as usize)
    }
}

/// ConnectionAborted once stopped, which `read_exact` and `write_all` do not retry.
pub struct DeadlineTcp<S = TcpStream> {
    stream: S,
    /// Without one, waits as long as the peer takes.
    deadline: Option<Instant>,
    silence: Option<Duration>,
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
            silence: None,
            stop,
        };
        connecting.connected()
    }
}

impl<S: Borrow<TcpStream>> DeadlineTcp<S> {
    pub fn new(stream: S, deadline: impl Into<Option<Instant>>) -> io::Result<Self> {
        stream.borrow().set_nonblocking(true)?;
        Ok(Self {
            stream,
            deadline: deadline.into(),
            silence: None,
            stop: None,
        })
    }

    pub fn connecting(stream: S, deadline: impl Into<Option<Instant>>) -> io::Result<Self> {
        let connecting = Self {
            stream,
            deadline: deadline.into(),
            silence: None,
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

    pub fn stop_on(mut self, stop: Arc<Signal>) -> Self {
        self.stop = Some(stop);
        self
    }

    pub fn silent_for(mut self, limit: impl Into<Option<Duration>>) -> Self {
        self.silence = limit.into();
        self
    }

    pub fn set_deadline(&mut self, deadline: impl Into<Option<Instant>>) {
        self.deadline = deadline.into();
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    fn left(&self, silent: Option<Instant>) -> io::Result<Duration> {
        if self.stop.as_ref().is_some_and(|stop| stop.is_raised()) {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let end = self.deadline.into_iter().chain(silent).min();
        end.map_or(Ok(Duration::MAX), time_left)
    }

    fn wait(&self, interest: Interest) -> io::Result<()> {
        let stream = (self.stream.borrow() as &dyn Pollable, interest);
        let stop = match &self.stop {
            Some(stop) => Some((stop.waker()? as &dyn Pollable, Interest::Read)),
            None => None,
        };
        let silent = self
            .silence
            .and_then(|limit| Instant::now().checked_add(limit));
        while !any_ready(
            [Some(stream), stop].into_iter().flatten(),
            self.left(silent)?,
        )? {}
        self.left(None).map(drop)
    }

    fn once_ready(
        &self,
        interest: Interest,
        mut call: impl FnMut(&TcpStream) -> io::Result<usize>,
    ) -> io::Result<usize> {
        loop {
            self.left(None)?;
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
