//! Listening sockets. The unspecified IPv6 address takes IPv4 as well on every platform, as the
//! listen address conflict check in onetdns-config assumes. std leaves `IPV6_V6ONLY` at the OS
//! default, which is on in Windows and in Linux with `net.ipv6.bindv6only=1`.

use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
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

/// Opened like `crate::udp::bind`.
pub fn udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    crate::udp::open(addr, is_dual_stack(addr))
}

#[cfg(unix)]
pub(crate) use sys::dual_stack_udp;

#[cfg(unix)]
mod sys {
    use std::io;
    use std::net::{SocketAddr, TcpListener, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::LISTEN_BACKLOG;
    use crate::posix::{bind, check, set_option as set};

    /// An IPv6 socket bound to `addr` with `IPV6_V6ONLY` off. Closes on exec like std's sockets, or
    /// the executable an update starts would inherit the listener.
    fn bound(addr: SocketAddr, kind: libc::c_int) -> io::Result<OwnedFd> {
        if !addr.is_ipv6() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let kind = kind | libc::SOCK_CLOEXEC;
        // SAFETY: every argument is a plain value.
        let raw = unsafe { libc::socket(libc::AF_INET6, kind, 0) };
        check(raw)?;
        // SAFETY: the socket was just opened and nothing else owns it; `fd` closes it.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        // SAFETY: a live socket.
        check(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
        #[cfg(target_vendor = "apple")]
        set(&fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1)?;
        set(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0)?;
        if kind & libc::SOCK_STREAM == libc::SOCK_STREAM {
            // std sets it on Unix listeners so a restart can rebind at once.
            set(&fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
        }
        bind(&fd, addr)?;
        Ok(fd)
    }

    pub(crate) fn dual_stack_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
        let fd = bound(addr, libc::SOCK_STREAM)?;
        // SAFETY: a live, bound socket.
        check(unsafe { libc::listen(fd.as_raw_fd(), LISTEN_BACKLOG) })?;
        Ok(TcpListener::from(fd))
    }

    pub(crate) fn dual_stack_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
        Ok(UdpSocket::from(bound(addr, libc::SOCK_DGRAM)?))
    }
}

#[cfg(windows)]
mod sys {
    use std::io;
    use std::net::{SocketAddr, TcpListener};
    use std::os::windows::io::{FromRawSocket, RawSocket};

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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpStream};
    use std::time::Duration;

    /// Hosts without IPv6 cannot open the listener at all.
    fn ipv6_available() -> bool {
        TcpListener::bind("[::1]:0").is_ok()
    }

    #[test]
    /// A loop that skipped a lasting failure would spin, and one that paused for a lost connection
    /// would let any peer slow it down by resetting connections before they are taken.
    fn only_a_failure_of_the_connection_itself_lets_accept_continue() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::Interrupted,
        ] {
            assert!(
                accept_may_continue(&kind.into()),
                "{kind:?} 뒤에 다음 연결을 바로 받지 않습니다"
            );
        }
        for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::OutOfMemory] {
            assert!(
                !accept_may_continue(&kind.into()),
                "{kind:?} 뒤에 쉬지 않고 다시 받습니다"
            );
        }
        #[cfg(unix)]
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS] {
            assert!(
                !accept_may_continue(&io::Error::from_raw_os_error(code)),
                "디스크립터나 버퍼가 모자란데 쉬지 않고 다시 받습니다: {code}"
            );
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert!(
            accept_may_continue(&io::Error::from_raw_os_error(libc::EPROTO)),
            "연결이 실어 온 네트워크 오류 뒤에 다음 연결을 바로 받지 않습니다"
        );
        #[cfg(windows)]
        {
            const WSAEMFILE: i32 = 10024;
            assert!(
                !accept_may_continue(&io::Error::from_raw_os_error(WSAEMFILE)),
                "소켓이 모자란데 쉬지 않고 다시 받습니다"
            );
        }
    }

    #[test]
    fn unspecified_ipv6_tcp_listener_accepts_ipv4() {
        if !ipv6_available() {
            return;
        }
        let listener = tcp("[::]:0".parse().unwrap()).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let (mut accepted, peer) = listener.accept().unwrap();
        assert_eq!(
            peer.ip().to_canonical(),
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        client.write_all(b"x").unwrap();
        let mut byte = [0u8; 1];
        accepted.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"x");
        assert!(
            TcpStream::connect(("::1", port)).is_ok(),
            "IPv6 still works"
        );
    }

    #[test]
    fn unspecified_ipv6_udp_listener_receives_ipv4() {
        if !ipv6_available() {
            return;
        }
        let server = udp("[::]:0".parse().unwrap()).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let port = server.local_addr().unwrap().port();
        let client = crate::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client.send_to(b"q", (Ipv4Addr::LOCALHOST, port)).unwrap();
        let mut buf = [0u8; 8];
        let (n, from) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"q");
        server.send_to(b"a", from).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let n = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"a");
    }

    #[test]
    fn specific_addresses_keep_their_family() {
        assert!(!is_dual_stack("[::1]:53".parse().unwrap()));
        assert!(!is_dual_stack("0.0.0.0:53".parse().unwrap()));
        assert!(is_dual_stack("[::]:53".parse().unwrap()));
    }
}
