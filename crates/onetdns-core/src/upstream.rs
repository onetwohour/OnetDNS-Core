//! Sockets toward upstream servers: the servers queries are forwarded to and the authorities
//! recursion asks. Outside input decides how many queries wait on them, so each of these sockets
//! holds one of `limit` places, and together they cannot take the descriptors client connections,
//! listeners and files need.

use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::ops::{Deref, DerefMut};
use std::time::{Duration, Instant};

use crate::places::{Place, Places};

static OPEN: Places = Places::new();

/// Upstream sockets the process may hold at once: a quarter of the descriptor limit, leaving the
/// rest to client connections, listeners and files.
pub fn limit() -> usize {
    crate::udp::descriptor_limit() / 4
}

/// A UDP socket for queries to leave from `source`, on a random port.
pub fn udp(source: SocketAddr) -> io::Result<Socket<UdpSocket>> {
    Socket::open(|| crate::udp::outgoing(source))
}

/// Starts connecting to `addr`, as `crate::tcp::start_connect` does.
pub fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<Socket<TcpStream>> {
    Socket::open(|| crate::tcp::start_connect(addr, source))
}

/// Connects to `addr` within `timeout`; the stream it returns blocks.
pub fn connect(
    addr: SocketAddr,
    source: SocketAddr,
    timeout: Duration,
) -> io::Result<Socket<TcpStream>> {
    Socket::open(|| crate::tcp::connect_from(addr, source, timeout))
}

/// A socket toward an upstream server, holding its place until it closes.
#[derive(Debug)]
pub struct Socket<S> {
    socket: S,
    _place: Place<'static>,
}

impl<S> Socket<S> {
    /// Runs `open` in a free place. It fails with `QuotaExceeded` while no place is free, opening
    /// nothing, and when the host has no socket to give: either way no server was asked.
    fn open(open: impl FnOnce() -> io::Result<S>) -> io::Result<Self> {
        Self::open_in(&OPEN, limit(), open)
    }

    fn open_in(
        places: &'static Places,
        limit: usize,
        open: impl FnOnce() -> io::Result<S>,
    ) -> io::Result<Self> {
        let place = places.take(limit).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::QuotaExceeded,
                "Too many sockets to upstream servers are already open",
            )
        })?;
        Ok(Self {
            socket: opened(open)?,
            _place: place,
        })
    }
}

impl Socket<TcpStream> {
    /// Starts connecting to `addr` in this socket's place and closes the socket, so a connection
    /// that failed makes way for its replacement even when no other place is free.
    pub fn reconnect(&mut self, addr: SocketAddr, source: SocketAddr) -> io::Result<()> {
        self.socket = opened(|| crate::tcp::start_connect(addr, source))?;
        Ok(())
    }
}

/// Runs `open`, telling a host out of sockets apart as `QuotaExceeded`.
fn opened<S>(open: impl FnOnce() -> io::Result<S>) -> io::Result<S> {
    open().map_err(|error| {
        if host_out_of_sockets(&error) {
            io::Error::new(io::ErrorKind::QuotaExceeded, error)
        } else {
            error
        }
    })
}

/// Out of descriptors, in the process or the system, or of kernel memory for socket buffers: the
/// host had no socket to give, which says nothing about the server it was meant for.
pub fn host_out_of_sockets(error: &io::Error) -> bool {
    #[cfg(unix)]
    const CODES: [i32; 3] = [libc::EMFILE, libc::ENFILE, libc::ENOBUFS];
    // WSAEMFILE and WSAENOBUFS.
    #[cfg(windows)]
    const CODES: [i32; 2] = [10024, 10055];
    error.kind() == io::ErrorKind::OutOfMemory
        || error
            .raw_os_error()
            .is_some_and(|code| CODES.contains(&code))
}

impl<S> Deref for Socket<S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.socket
    }
}

impl<S> DerefMut for Socket<S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.socket
    }
}

impl<S: Read> Read for Socket<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.socket.read(buf)
    }
}

impl<S: Write> Write for Socket<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.socket.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

impl<S: crate::tcp::SocketTimeouts> crate::tcp::SocketTimeouts for Socket<S> {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> io::Result<usize> {
        self.socket.send_by(bufs, deadline)
    }
}

#[cfg(unix)]
impl<S: std::os::fd::AsFd> std::os::fd::AsFd for Socket<S> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(unix)]
impl<S: std::os::fd::AsRawFd> std::os::fd::AsRawFd for Socket<S> {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.socket.as_raw_fd()
    }
}

#[cfg(windows)]
impl<S: std::os::windows::io::AsSocket> std::os::windows::io::AsSocket for Socket<S> {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        self.socket.as_socket()
    }
}

#[cfg(windows)]
impl<S: std::os::windows::io::AsRawSocket> std::os::windows::io::AsRawSocket for Socket<S> {
    fn as_raw_socket(&self) -> std::os::windows::io::RawSocket {
        self.socket.as_raw_socket()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_socket_reconnects_in_its_own_place() {
        static PLACES: Places = Places::new();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let source = SocketAddr::from(([0, 0, 0, 0], 0));
        let start = || crate::tcp::start_connect(addr, source);
        let mut socket = Socket::open_in(&PLACES, 1, start).unwrap();
        assert!(Socket::open_in(&PLACES, 1, start).is_err());
        socket
            .reconnect(addr, source)
            .expect("자리가 모두 찼다고 실패한 연결을 바꾸지 못했습니다");
    }
}
