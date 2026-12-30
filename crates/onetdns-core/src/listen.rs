//! Listening sockets. The unspecified IPv6 address takes IPv4 as well on every platform, as the
//! listen address conflict check in onetdns-config assumes. std leaves `IPV6_V6ONLY` at the OS
//! default, which is on in Windows and in Linux with `net.ipv6.bindv6only=1`.

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

/// The accept queue std's `TcpListener::bind` asks for; listeners opened here ask for the same.
pub const LISTEN_BACKLOG: i32 = 128;

/// How long an accept loop pauses after an accept fails for want of descriptors or buffers. The
/// failure lasts until something is freed while the listener stays readable, so the loop would
/// spin. The wait is the longest part of a failed round: a loop that watches many connections
/// already spaces its waits with `PacedPoll`, and one that watches a few waits about a
/// microsecond, so a lasting failure takes under a tenth of a core.
pub const ACCEPT_RETRY: Duration = Duration::from_millis(2);

/// Whether an accept loop may take the next connection at once after `error`: a signal came, or
/// the failure was the connection's own. The peer reset or abandoned it in the queue, or, on Linux,
/// accept reported a network error the connection carried. Other failures, such as running out of
/// descriptors, last until something is freed.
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

/// Whether a listener on `addr` also takes IPv4.
pub fn is_dual_stack(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(v6) if v6.ip().is_unspecified())
}

pub fn tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    if is_dual_stack(addr) {
        sys::dual_stack_tcp(addr)
    } else {
        TcpListener::bind(addr)
    }
}

/// Makes [`accept`] on `listener` return at once, with connections that neither block nor hold back
/// small writes.
pub fn prepare(listener: &TcpListener) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    // Set on every connection, it would cost a call each.
    sys::set_nodelay(listener)
}

/// The next connection of a prepared listener. WouldBlock when none waits.
pub fn accept(listener: &TcpListener) -> io::Result<(TcpStream, SocketAddr)> {
    sys::accept(listener)
}

/// Opened like `crate::udp::bind`.
pub fn udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    crate::udp::open(addr, is_dual_stack(addr))
}

#[cfg(unix)]
pub(crate) use sys::dual_stack_udp;
#[cfg(target_os = "linux")]
pub use sys::{shared_tcp, shared_udp};

#[cfg(unix)]
mod sys {
    use std::io;
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{is_dual_stack, LISTEN_BACKLOG};
    #[cfg(any(target_os = "linux", target_os = "android"))]
    use crate::posix::address;
    use crate::posix::{bind, check, set_option as set};

    /// A socket bound to `addr`, in the SO_REUSEPORT group there if `shared`. Closes on exec like
    /// std's sockets, or the executable an update starts would inherit the listener.
    fn bound(addr: SocketAddr, kind: libc::c_int, shared: bool) -> io::Result<OwnedFd> {
        let family = match addr {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let kind = kind | libc::SOCK_CLOEXEC;
        // SAFETY: every argument is a plain value.
        let raw = unsafe { libc::socket(family, kind, 0) };
        check(raw)?;
        // SAFETY: the socket was just opened and nothing else owns it; `fd` closes it.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        // SAFETY: a live socket.
        check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
        #[cfg(target_vendor = "apple")]
        set(&fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1)?;
        if is_dual_stack(addr) {
            set(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
        }
        if shared || kind & libc::SOCK_STREAM == libc::SOCK_STREAM {
            // std sets it on Unix listeners so a restart can rebind at once.
            set(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        }
        if shared {
            set(&fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)?;
        }
        bind(&fd, addr)?;
        Ok(fd)
    }

    fn listening(addr: SocketAddr, shared: bool) -> io::Result<TcpListener> {
        let fd = bound(addr, libc::SOCK_STREAM, shared)?;
        // SAFETY: a live, bound socket.
        check(unsafe { libc::listen(fd.as_raw_fd(), LISTEN_BACKLOG) })?;
        Ok(TcpListener::from(fd))
    }

    pub(crate) fn dual_stack_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        listening(addr, false)
    }

    pub(crate) fn dual_stack_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
        Ok(bound(addr, libc::SOCK_DGRAM, false)?.into())
    }

    /// One of several listeners on `addr`, which the kernel deals the connections to.
    #[cfg(target_os = "linux")]
    pub fn shared_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        listening(addr, true)
    }

    /// One of several sockets on `addr`. The kernel hands a client's datagrams to the same one.
    #[cfg(target_os = "linux")]
    pub fn shared_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
        Ok(bound(addr, libc::SOCK_DGRAM, true)?.into())
    }

    pub(super) fn set_nodelay(listener: &TcpListener) -> io::Result<()> {
        set(listener, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1)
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
        let peer = address(&peer).ok_or(io::ErrorKind::Unsupported)?;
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

    use crate::winsock;

    pub(crate) fn dual_stack_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        let handle = winsock::open(&addr, winsock::SOCK_STREAM, winsock::IPPROTO_TCP)?;
        // SAFETY: the socket was just opened and has no other owner; `listener` closes it.
        let listener = unsafe { TcpListener::from_raw_socket(handle as RawSocket) };
        winsock::set_option(handle, winsock::IPPROTO_IPV6, winsock::IPV6_V6ONLY, 0)?;
        winsock::bind(handle, addr)?;
        winsock::listen(handle)?;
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
