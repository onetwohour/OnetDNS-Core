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

/// Whether a receive failed for a datagram longer than the buffer, which Windows drops whole with
/// WSAEMSGSIZE where others cut it short. The socket goes on working.
pub fn dropped_whole(error: &io::Error) -> bool {
    cfg!(windows) && error.raw_os_error() == Some(10_040)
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
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

    use crate::winsock;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    const SIO_UDP_NETRESET: u32 = 0x9800_000F;
    const WSAENOBUFS: i32 = 10_055;

    /// The ports Windows picks from unless told otherwise.
    const DYNAMIC_PORTS: usize = 1 << 14;
    /// Tries at a random port. Even if every other try gives the same port, that one is left as the
    /// last no more often than any other of the dynamic ports.
    const RANDOM_PORT_TRIES: u32 = DYNAMIC_PORTS.ilog2();

    /// For IPv4 and IPv6, whose taken ports differ.
    static PICKS: [Picks; 2] = [const { Picks::new() }; 2];

    /// Binds through Winsock to set options that std's `UdpSocket::bind` gives no chance to set
    /// before `bind`: dual-stack, and on port 0 a random port rather than the next one.
    pub(super) fn bind_raw(addr: SocketAddr, dual_stack: bool) -> io::Result<UdpSocket> {
        if addr.port() != 0 {
            return bind_once(addr, dual_stack);
        }
        let picks = &PICKS[usize::from(addr.is_ipv6())];
        for _ in 1..RANDOM_PORT_TRIES {
            match bind_once(addr, dual_stack) {
                Ok(socket) if picks.stands_in(socket.local_addr()?.port()) => {}
                // A pick that lands among taken ports can fail while others are free.
                Err(error) if error.raw_os_error() == Some(WSAENOBUFS) => {}
                result => return result,
            }
        }
        bind_once(addr, dual_stack)
    }

    fn bind_once(addr: SocketAddr, dual_stack: bool) -> io::Result<UdpSocket> {
        let handle = winsock::open(&addr, winsock::SOCK_DGRAM, winsock::IPPROTO_UDP)?;
        // SAFETY: the socket was just opened and has no other owner; `socket` closes it.
        let socket = unsafe { UdpSocket::from_raw_socket(handle as RawSocket) };
        if addr.port() == 0 {
            winsock::set_option(handle, winsock::SOL_SOCKET, winsock::SO_RANDOMIZE_PORT, 1)?;
        }
        if dual_stack {
            winsock::set_option(handle, winsock::IPPROTO_IPV6, winsock::IPV6_V6ONLY, 0)?;
        }
        winsock::bind(handle, addr)?;
        Ok(socket)
    }

    /// The random ports Windows picked lately. For a taken port it gives the next free one, so the
    /// port above a run of taken ones, such as the blocks Hyper-V reserves, comes up for the whole
    /// run, and whoever knows that port can forge answers to it. It gives itself away by coming up
    /// again while the port below it does not.
    pub(super) struct Picks {
        count: AtomicUsize,
        /// A bit for each port, in this round of picks and in the one before.
        seen: [[AtomicU64; 1 << 10]; 2],
    }

    impl Picks {
        /// Picks in a round, enough that one in e^4 free ports at most goes unseen through it.
        const ROUND: usize = 4 * DYNAMIC_PORTS;

        pub(super) const fn new() -> Self {
            Picks {
                count: AtomicUsize::new(0),
                seen: [const { [const { AtomicU64::new(0) }; 1 << 10] }; 2],
            }
        }

        /// Notes that Windows picked `port`, and tells whether it stands in for taken ones.
        pub(super) fn stands_in(&self, port: u16) -> bool {
            let pick = self.count.fetch_add(1, Relaxed);
            let round = &self.seen[pick / Self::ROUND % 2];
            if pick % Self::ROUND == 0 {
                for word in round {
                    word.store(0, Relaxed);
                }
            }
            let place = |port: u16| (usize::from(port / 64), 1 << (port % 64));
            let seen = |port| {
                let (word, bit) = place(port);
                self.seen
                    .iter()
                    .any(|round| round[word].load(Relaxed) & bit != 0)
            };
            let stands_in = seen(port) && !seen(port.wrapping_sub(1));
            let (word, bit) = place(port);
            round[word].fetch_or(bit, Relaxed);
            stands_in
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

    pub(super) fn port_range() -> Option<usize> {
        let range = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()?;
        let mut ends = range.split_whitespace().map(str::parse::<usize>);
        let (first, last) = (ends.next()?.ok()?, ends.next()?.ok()?);
        Some(last.checked_sub(first)? + 1)
    }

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

/// How many ports the system picks from for a socket that asked for none. UDP sockets cannot share
/// one, so no more than that can wait for answers at once.
pub fn ephemeral_ports() -> usize {
    static PORTS: OnceLock<usize> = OnceLock::new();
    *PORTS.get_or_init(|| {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(ports) = linux::port_range() {
            return ports;
        }
        // 49152 to 65535, which IANA sets aside and Windows and macOS use.
        1 << 14
    })
}

/// The process's soft limit on open descriptors; on Windows, the most handles a process can have.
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
            1 << 24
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
