//! Sockets that wait on another host, each on a port of its own: toward the servers queries are
//! forwarded to, the authorities recursion asks and the targets DNSCrypt queries are relayed to,
//! and those of TFTP transfers. Outside input decides how many there are, so each holds one of
//! `limit` places, and whoever holds many keeps no more than it leaves for the others.

mod room;
mod sockets;

use std::io::{self, IoSlice, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::ops::{Deref, DerefMut};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::places::{Place, Places};

pub(crate) use room::bytes;
pub use room::{Pool, Room, EXCHANGE_BYTES};
pub use sockets::{Udp, UdpSockets};

static OPEN: Places = Places::new();

static CLOSE_IDLE: OnceLock<fn() -> bool> = OnceLock::new();

/// How many the process may hold now: one for each port the system can give them, taking no more
/// descriptors than they and client connections leave for the rest.
pub fn limit() -> usize {
    let free = crate::udp::descriptor_limit().saturating_sub(crate::admission::client_sockets());
    crate::udp::ephemeral_ports().min(free / 2)
}

/// How many more may open now. An owner that holds no more than this always leaves some for the
/// others, however many owners there are.
pub fn left() -> usize {
    OPEN.left(limit())
}

pub(crate) fn open() -> usize {
    OPEN.held()
}

/// Has `close_idle` called when a socket cannot open for want of a place, to close one kept only
/// for later queries. It returns false when there is none. The first call decides.
pub fn on_shortage(close_idle: fn() -> bool) {
    let _ = CLOSE_IDLE.set(close_idle);
}

/// A UDP socket for queries to leave from `source`, on a random port.
pub fn udp(source: SocketAddr) -> io::Result<Socket<UdpSocket>> {
    Socket::open(|| crate::udp::outgoing(source))
}

/// A UDP socket at a listener's `addr` for one of its peers, on a random port.
pub fn udp_at(addr: IpAddr) -> io::Result<Socket<UdpSocket>> {
    Socket::open(|| crate::listen::udp(SocketAddr::new(addr, 0)))
}

/// A UDP socket connected to `target`, on a random port.
pub fn udp_to(target: SocketAddr) -> io::Result<Socket<UdpSocket>> {
    Socket::open(|| crate::udp::connect(target))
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
    /// Runs `open` in a free place, closing idle sockets while it takes that. It fails with
    /// `QuotaExceeded` when no place is free, opening nothing, and when the host has no socket to
    /// give: either way no server was asked.
    fn open(open: impl Fn() -> io::Result<S>) -> io::Result<Self> {
        loop {
            match Self::open_in(&OPEN, limit(), &open) {
                Err(error)
                    if is_shortage(&error) && CLOSE_IDLE.get().is_some_and(|close| close()) => {}
                opened => return opened,
            }
        }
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

/// A socket that failed makes way for its replacement even when no other place is free. It closes
/// only after the replacement opened, as [`crate::poll::Watch::follow`] needs.
impl Socket<TcpStream> {
    /// Starts connecting to `addr` in this socket's place.
    pub fn reconnect(&mut self, addr: SocketAddr, source: SocketAddr) -> io::Result<()> {
        self.socket = opened(|| crate::tcp::start_connect(addr, source))?;
        Ok(())
    }
}

impl Socket<UdpSocket> {
    /// Moves to a new socket and with it to a new port, in this one's place.
    pub fn reopen(&mut self, source: SocketAddr) -> io::Result<()> {
        self.socket = opened(|| crate::udp::outgoing(source))?;
        Ok(())
    }
}

fn is_shortage(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::QuotaExceeded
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
#[path = "../tests/unit/upstream.rs"]
mod tests;
