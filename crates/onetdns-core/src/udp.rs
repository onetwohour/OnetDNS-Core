//! UDP sockets that behave the same on Windows and Unix. Open every UDP socket with `bind`, and a
//! listening one with `crate::listen::udp`.

use std::cell::RefCell;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::OnceLock;
use std::time::Duration;

/// Once its server stops, a query the server already read is answered within this or dropped.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(1);

/// Opens a UDP socket. On Windows, ICMP errors no longer fail later receives, and port 0 gets a
/// random port instead of the next one in sequence.
pub fn bind(addr: impl Into<SocketAddr>) -> io::Result<UdpSocket> {
    open(addr.into(), false)
}

/// Opens a UDP socket on a random port, connected to `target`. ICMP errors then belong to that
/// target, so on Windows too they fail the next receive.
#[allow(clippy::disallowed_methods)]
pub fn connect(target: SocketAddr) -> io::Result<UdpSocket> {
    let any: SocketAddr = match target {
        SocketAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    #[cfg(windows)]
    let socket = windows::bind_raw(any, false)?;
    #[cfg(not(windows))]
    let socket = UdpSocket::bind(any)?;
    socket.connect(target)?;
    Ok(socket)
}

/// Opens a socket for queries to leave from `source`, on a random port. On Unix an unspecified
/// source is left to the first send, which picks the port as bind would, so the socket costs one
/// call fewer.
pub(crate) fn outgoing(source: SocketAddr) -> io::Result<UdpSocket> {
    #[cfg(unix)]
    if source.ip().is_unspecified() && source.port() == 0 {
        return unix::unbound(source);
    }
    bind(source)
}

/// Whether `socket` gave up the port the system picked for it, so that its next datagram leaves
/// from another. What came to the old one stays queued.
pub(crate) fn leave_port(socket: &UdpSocket) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux::leave_port(socket)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = socket;
        false
    }
}

/// Hands `read` the next datagram, in a buffer the thread keeps.
pub fn receive<T>(socket: &UdpSocket, read: impl FnOnce(&[u8], SocketAddr) -> T) -> io::Result<T> {
    thread_local! {
        static BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0; 65_535]);
    }
    BUFFER.with_borrow_mut(|buffer| {
        let (len, from) = socket.recv_from(buffer)?;
        Ok(read(&buffer[..len], from))
    })
}

/// `dual_stack` is for the unspecified IPv6 address only; see `crate::listen`.
#[allow(clippy::disallowed_methods)]
pub(crate) fn open(addr: SocketAddr, dual_stack: bool) -> io::Result<UdpSocket> {
    #[cfg(windows)]
    {
        let socket = if addr.port() == 0 || dual_stack {
            windows::bind_raw(addr, dual_stack)?
        } else {
            UdpSocket::bind(addr)?
        };
        windows::ignore_icmp_errors(&socket)?;
        Ok(socket)
    }
    #[cfg(not(windows))]
    {
        if dual_stack {
            crate::listen::dual_stack_udp(addr)
        } else {
            UdpSocket::bind(addr)
        }
    }
}

/// For sockets whose datagrams can exceed 1500 bytes, such as DNSCrypt's, which run up to 4096. On
/// Linux, IPv4 then goes out without DF so routers can fragment it, and IPv6 is fragmented here at
/// the 1280-byte minimum MTU, so a jumbo-frame interface does not lose them at the first 1500-byte
/// hop. QUIC must keep DF and does not use this.
pub fn allow_fragmentation(socket: &UdpSocket) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(error) = linux::allow_fragmentation(socket) {
        use std::sync::atomic::{AtomicBool, Ordering};
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            crate::warn!(event = "udp.fragmentation_unavailable", %error, "Could not let large UDP datagrams be fragmented; on hosts with jumbo frames they may be lost");
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = socket;
}

/// The receive timeout for a socket several threads read. A Windows receive that ends on its
/// timeout drops the datagram arriving at that moment, and with many threads timing out
/// periodically, queries occasionally vanish. So on Windows those threads wait without a timeout and
/// are woken with `wake_readers` when they must stop.
pub fn shared_read_timeout(poll: Duration) -> Option<Duration> {
    if cfg!(windows) {
        None
    } else {
        Some(poll)
    }
}

/// Sends one-byte datagrams, which no listener answers, to the socket bound to `addr` until
/// `running` reports no reader left. Each reader answers what it already received and checks its
/// stop flag before the next receive; one busy with a slow request gets its wake-up after finishing
/// it.
pub fn wake_readers(addr: SocketAddr, running: impl Fn() -> usize) -> io::Result<()> {
    let wake = Wake::new(addr)?;
    loop {
        let running = running();
        if running == 0 {
            return Ok(());
        }
        wake.send(running);
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Sends one such datagram for each of `readers` and returns, so the readers of many sockets are
/// all woken before any is waited for.
pub fn ring_readers(addr: SocketAddr, readers: usize) -> io::Result<()> {
    if readers > 0 {
        Wake::new(addr)?.send(readers);
    }
    Ok(())
}

struct Wake {
    sender: UdpSocket,
    target: SocketAddr,
}

impl Wake {
    fn new(addr: SocketAddr) -> io::Result<Self> {
        let target = if addr.ip().is_unspecified() {
            match addr {
                SocketAddr::V4(v4) => SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, v4.port())),
                SocketAddr::V6(v6) => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, v6.port())),
            }
        } else {
            addr
        };
        let local: SocketAddr = if target.is_ipv4() {
            (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
        };
        Ok(Wake {
            sender: bind(local)?,
            target,
        })
    }

    fn send(&self, readers: usize) {
        for _ in 0..readers {
            let _ = self.sender.send_to(&[0], self.target);
        }
    }
}

/// Waits at most `timeout` for one datagram.
///
/// A Windows receive that ends on the socket timeout drops the datagram arriving at that moment,
/// so on Windows the socket gets no timeout and `WSAPoll` does the waiting. Use it only on a
/// socket one thread reads: if another thread takes the datagram after the poll, the receive
/// blocks without a limit.
#[derive(Debug, Clone, Copy)]
pub struct RecvWait {
    timeout: Duration,
}

impl RecvWait {
    /// Call `install` on the socket before receiving.
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    pub fn install(self, socket: &UdpSocket) -> io::Result<()> {
        if cfg!(windows) {
            socket.set_read_timeout(None)
        } else {
            socket.set_read_timeout(Some(self.timeout))
        }
    }

    /// Fails with `WouldBlock` or `TimedOut` when nothing arrives in time.
    pub fn recv_from(self, socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.wait(socket)?;
        socket.recv_from(buf)
    }

    /// Fails with `WouldBlock` or `TimedOut` when nothing arrives in time.
    pub fn recv(self, socket: &UdpSocket, buf: &mut [u8]) -> io::Result<usize> {
        self.wait(socket)?;
        socket.recv(buf)
    }

    fn wait(self, socket: &UdpSocket) -> io::Result<()> {
        #[cfg(windows)]
        if !crate::poll::readable(socket, self.timeout)? {
            return Err(io::ErrorKind::TimedOut.into());
        }
        #[cfg(not(windows))]
        let _ = socket;
        Ok(())
    }
}

#[cfg(windows)]
mod windows {
    use std::io;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};

    use crate::winsock;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    const SIO_UDP_NETRESET: u32 = 0x9800_000F;
    const WSAENOBUFS: i32 = 10_055;
    /// A random port that lands among taken ones can fail the bind with WSAENOBUFS while other
    /// ports are free; the next pick almost always succeeds.
    const RANDOM_PORT_BINDS: usize = 4;

    /// Binds through Winsock to set options that std's `UdpSocket::bind` gives no chance to set
    /// before `bind`: `SO_RANDOMIZE_PORT` on port 0, so Windows picks a random free port rather
    /// than the next one, and dual-stack.
    pub(super) fn bind_raw(addr: SocketAddr, dual_stack: bool) -> io::Result<UdpSocket> {
        let handle = winsock::open(&addr, winsock::SOCK_DGRAM, winsock::IPPROTO_UDP)?;
        // SAFETY: the socket was just opened and has no other owner; `socket` closes it.
        let socket = unsafe { UdpSocket::from_raw_socket(handle as RawSocket) };
        if addr.port() == 0 {
            winsock::set_option(handle, winsock::SOL_SOCKET, winsock::SO_RANDOMIZE_PORT, 1)?;
        }
        if dual_stack {
            winsock::set_option(handle, winsock::IPPROTO_IPV6, winsock::IPV6_V6ONLY, 0)?;
        }
        let mut binds = if addr.port() == 0 {
            RANDOM_PORT_BINDS
        } else {
            1
        };
        loop {
            binds -= 1;
            match winsock::bind(handle, addr) {
                Err(error) if binds > 0 && error.raw_os_error() == Some(WSAENOBUFS) => {}
                result => return result.map(|()| socket),
            }
        }
    }

    /// Stops ICMP port-unreachable and TTL-expired errors from failing the next receive.
    pub(super) fn ignore_icmp_errors(socket: &UdpSocket) -> io::Result<()> {
        for code in [SIO_UDP_CONNRESET, SIO_UDP_NETRESET] {
            winsock::ioctl(socket.as_raw_socket() as usize, code, 0)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
mod unix {
    use std::io;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::FromRawFd;

    use crate::posix;

    /// A socket of `family_of`'s family, bound by nothing yet.
    pub(super) fn unbound(family_of: SocketAddr) -> io::Result<UdpSocket> {
        let family = if family_of.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let kind = libc::SOCK_DGRAM | libc::SOCK_CLOEXEC;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let kind = libc::SOCK_DGRAM;
        // SAFETY: every argument is a plain value.
        let fd = unsafe { libc::socket(family, kind, 0) };
        posix::check(fd)?;
        // SAFETY: the socket was just opened and nothing else owns it; `socket` closes it.
        let socket = unsafe { UdpSocket::from_raw_fd(fd) };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            // SAFETY: a live socket.
            posix::check(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
        }
        Ok(socket)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use std::io;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::sync::OnceLock;

    /// RFC 8200.
    const IPV6_MIN_MTU: libc::c_int = 1280;

    fn set(
        socket: &UdpSocket,
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    ) -> io::Result<()> {
        // SAFETY: a live socket and an int option value that outlives the call.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&value as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// To disconnect a socket, connected or not, also takes its port. A sandbox that stands in for
    /// Linux may report success and leave the port, so the first socket that has one shows which.
    pub(super) fn leave_port(socket: &UdpSocket) -> bool {
        static LEAVES: OnceLock<bool> = OnceLock::new();
        let has_port = || socket.local_addr().is_ok_and(|addr| addr.port() != 0);
        match LEAVES.get() {
            Some(leaves) => *leaves && disconnect(socket),
            None => {
                has_port() && {
                    let leaves = disconnect(socket) && !has_port();
                    let _ = LEAVES.set(leaves);
                    leaves
                }
            }
        }
    }

    fn disconnect(socket: &UdpSocket) -> bool {
        let nowhere = libc::sockaddr {
            sa_family: libc::AF_UNSPEC as libc::sa_family_t,
            sa_data: [0; 14],
        };
        let len = std::mem::size_of_val(&nowhere) as libc::socklen_t;
        // SAFETY: a live socket and an address that outlives the call.
        unsafe { libc::connect(socket.as_raw_fd(), &nowhere, len) == 0 }
    }

    /// The IPv4 option also covers IPv4-mapped traffic on a dual-stack socket. OMIT, unlike DONT,
    /// ignores path MTUs learned from ICMP, which anyone can forge; kernels before 3.15 lack it.
    pub(super) fn allow_fragmentation(socket: &UdpSocket) -> io::Result<()> {
        let (level, name) = (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER);
        set(socket, level, name, libc::IP_PMTUDISC_OMIT)
            .or_else(|_| set(socket, level, name, libc::IP_PMTUDISC_DONT))?;
        if socket.local_addr()?.is_ipv6() {
            set(socket, libc::IPPROTO_IPV6, libc::IPV6_MTU, IPV6_MIN_MTU)?;
        }
        Ok(())
    }
}

/// The process's soft limit on open descriptors, which budgets for sockets are shares of. Windows
/// has no small descriptor table; its sockets run out of the dynamic port range instead, 16384
/// ports by default.
pub fn descriptor_limit() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        #[cfg(unix)]
        {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: getrlimit only writes the struct passed.
            if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
                return 1024;
            }
            usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX)
        }
        #[cfg(not(unix))]
        {
            16384
        }
    })
}

/// The receive buffer the kernel gives `sock`: how much it holds unread before it drops what
/// arrives.
pub fn receive_buffer(sock: &UdpSocket) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mut size: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `size` and `len` outlive the call, and `len` holds the size of `size`.
        let rc = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&mut size as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(usize::try_from(size).unwrap_or(0))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        let (level, name) = (crate::winsock::SOL_SOCKET, crate::winsock::SO_RCVBUF);
        let size = crate::winsock::get_option(sock.as_raw_socket() as usize, level, name)?;
        Ok(size as usize)
    }
}

#[cfg(test)]
#[path = "../tests/unit/udp.rs"]
mod tests;
