mod room;
mod sockets;

use std::borrow::Borrow;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::ops::{Deref, DerefMut};
use std::sync::OnceLock;

use crate::admission;
use crate::places::{Place, Places};

pub(crate) use room::bytes;
pub use room::{Pool, Room, EXCHANGE_BYTES, EXCHANGE_HEAP};
pub use sockets::{Udp, UdpSockets};

static OPEN: Places = Places::new();

static CLOSE_IDLE: OnceLock<fn() -> bool> = OnceLock::new();

pub fn limit() -> usize {
    let descriptors = admission::descriptors_beside(admission::sockets());
    crate::udp::ephemeral_ports().min(descriptors)
}

/// An owner that holds no more than this always leaves some for the others.
pub fn left() -> usize {
    OPEN.left(limit())
}

pub(crate) fn open() -> usize {
    OPEN.held()
}

/// The first call decides.
pub fn on_shortage(close_idle: fn() -> bool) {
    let _ = CLOSE_IDLE.set(close_idle);
}

pub fn udp(source: SocketAddr) -> io::Result<Socket<UdpSocket>> {
    Socket::open(|| crate::udp::outgoing(source))
}

pub fn udp_at(addr: IpAddr) -> io::Result<Socket<UdpSocket>> {
    Socket::open(|| crate::listen::udp(SocketAddr::new(addr, 0)))
}

pub fn udp_to(target: SocketAddr) -> io::Result<Socket<UdpSocket>> {
    Socket::open(|| crate::udp::connect(target))
}

pub fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<Socket<TcpStream>> {
    Socket::open(|| crate::tcp::start_connect(addr, source))
}

#[derive(Debug)]
pub struct Socket<S> {
    socket: S,
    _place: Place<'static>,
}

impl<S> Socket<S> {
    /// `QuotaExceeded` means no server was asked.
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

/// Closes after the replacement opened, as `Watch::follow` needs.
impl Socket<TcpStream> {
    pub fn reconnect(&mut self, addr: SocketAddr, source: SocketAddr) -> io::Result<()> {
        self.socket = opened(|| crate::tcp::start_connect(addr, source))?;
        Ok(())
    }
}

impl Socket<UdpSocket> {
    pub fn reopen(&mut self, source: SocketAddr) -> io::Result<()> {
        self.socket = opened(|| crate::udp::outgoing(source))?;
        Ok(())
    }
}

fn is_shortage(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::QuotaExceeded
}

fn opened<S>(open: impl FnOnce() -> io::Result<S>) -> io::Result<S> {
    open().map_err(|error| {
        if host_out_of_sockets(&error) {
            io::Error::new(io::ErrorKind::QuotaExceeded, error)
        } else {
            error
        }
    })
}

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

impl Borrow<TcpStream> for Socket<TcpStream> {
    fn borrow(&self) -> &TcpStream {
        &self.socket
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
