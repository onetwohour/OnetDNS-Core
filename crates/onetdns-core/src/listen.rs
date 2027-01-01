//! std leaves `IPV6_V6ONLY` at the OS default, which differs.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

/// Every system cuts it to the limit its operator sets, such as `net.core.somaxconn`.
const BACKLOG: i32 = i32::MAX;

/// The listener stays readable while descriptors are out, so the loop would spin.
pub const ACCEPT_RETRY: Duration = Duration::from_millis(2);

/// Running out of descriptors lasts; an error of the connection's own does not.
pub fn accept_may_continue(error: &io::Error) -> bool {
    use io::ErrorKind::{
        ConnectionAborted, ConnectionReset, HostUnreachable, Interrupted, NetworkDown,
        NetworkUnreachable,
    };
    if matches!(
        error.kind(),
        Interrupted
            | ConnectionAborted
            | ConnectionReset
            | NetworkDown
            | NetworkUnreachable
            | HostUnreachable
    ) {
        return true;
    }
    // accept(2) on Linux names these, with the network errors above, as ones to retry.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(code) = error.raw_os_error() {
        return matches!(
            code,
            libc::EPROTO | libc::ENOPROTOOPT | libc::EHOSTDOWN | libc::ENONET | libc::EOPNOTSUPP
        );
    }
    false
}

pub fn is_dual_stack(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified())
}

pub fn tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    sys::tcp(addr)
}

pub fn prepare(listener: &TcpListener) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    // Set on every connection, it would cost a call each.
    sys::set_nodelay(listener)
}

pub fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    sys::accept(listener)
}

pub fn udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    crate::udp::open(addr, is_dual_stack(addr))
}

#[cfg(target_os = "linux")]
pub use sys::{shared_tcp, shared_udp};

#[cfg(unix)]
mod sys {
    use std::io;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use std::os::fd::FromRawFd;

    use super::{is_dual_stack, BACKLOG};
    use crate::posix::{self, check};

    fn listening(addr: SocketAddr, shared: bool) -> io::Result<TcpListener> {
        let fd = posix::bound(addr, libc::SOCK_STREAM, is_dual_stack(addr), shared)?;
        // SAFETY: a live, bound socket.
        check(unsafe { libc::listen(fd.as_raw_fd(), BACKLOG) })?;
        Ok(TcpListener::from(fd))
    }

    pub(super) fn tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        listening(addr, false)
    }

    #[cfg(target_os = "linux")]
    pub fn shared_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        listening(addr, true)
    }

    #[cfg(target_os = "linux")]
    pub fn shared_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
        Ok(posix::bound(addr, libc::SOCK_DGRAM, is_dual_stack(addr), true)?.into())
    }

    pub(super) fn set_nodelay(listener: &TcpListener) -> io::Result<()> {
        posix::set_option(listener, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)
    }

    /// Linux does not hand the listener's mode down as the others do.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
        // SAFETY: all-zero bytes are a valid sockaddr_storage.
        let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: a live socket, and `peer` and `len`, which holds its size, outlive the call.
        let raw = unsafe {
            libc::accept4(
                listener.as_raw_fd(),
                (&mut peer as *mut libc::sockaddr_storage).cast(),
                &mut len,
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        };
        check(raw)?;
        // SAFETY: the socket was just opened and nothing else owns it.
        let stream = unsafe { TcpStream::from_raw_fd(raw) };
        let peer = posix::address(&peer).ok_or(io::ErrorKind::Unsupported)?;
        Ok((stream, peer))
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(super) fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
        listener.accept()
    }
}

#[cfg(windows)]
mod sys {
    use std::io;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};

    use super::{is_dual_stack, BACKLOG};
    use crate::winsock;

    pub(super) fn tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        let handle = winsock::open(&addr, winsock::SOCK_STREAM, winsock::IPPROTO_TCP)?;
        // SAFETY: the socket was just opened and has no other owner; `listener` closes it.
        let listener = unsafe { TcpListener::from_raw_socket(handle as RawSocket) };
        if is_dual_stack(addr) {
            winsock::set_option(handle, winsock::IPPROTO_IPV6, winsock::IPV6_V6ONLY, 0)?;
        }
        winsock::bind(handle, addr)?;
        winsock::listen(handle, BACKLOG)?;
        Ok(listener)
    }

    pub(super) fn set_nodelay(listener: &TcpListener) -> io::Result<()> {
        let handle = listener.as_raw_socket() as usize;
        winsock::set_option(handle, winsock::IPPROTO_TCP, winsock::TCP_NODELAY, 1)
    }

    pub(super) fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
        listener.accept()
    }
}

#[cfg(test)]
#[path = "../tests/unit/listen.rs"]
mod tests;
