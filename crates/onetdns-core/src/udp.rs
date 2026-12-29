//! UDP sockets that behave the same on Windows and Unix. Open every UDP socket with `bind`, and a
//! listening one with `crate::listen::udp`.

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
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::time::Duration;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn large_datagrams_may_be_fragmented() {
        use std::os::fd::AsRawFd;
        let get = |socket: &UdpSocket, level, name| {
            let mut value: libc::c_int = -1;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: a live socket and an int-sized output buffer.
            let rc = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    level,
                    name,
                    (&mut value as *mut libc::c_int).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "{}", io::Error::last_os_error());
            value
        };
        let v4 = bind(([127, 0, 0, 1], 0)).unwrap();
        // A dual-stack socket, which also carries IPv4-mapped traffic.
        let v6 = crate::listen::udp(SocketAddr::from(([0u16; 8], 0))).unwrap();
        for socket in [&v4, &v6] {
            linux::allow_fragmentation(socket).unwrap();
            assert_eq!(
                get(socket, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
                libc::IP_PMTUDISC_OMIT
            );
        }
    }

    fn ports_in_sequence(ip: IpAddr) -> usize {
        let sockets: Vec<UdpSocket> = (0..16).map(|_| bind((ip, 0)).expect("bind")).collect();
        let ports: Vec<u16> = sockets
            .iter()
            .map(|socket| {
                let local = socket.local_addr().unwrap();
                assert_eq!(local.ip(), ip);
                local.port()
            })
            .collect();
        ports
            .windows(2)
            .filter(|pair| pair[1] == pair[0].wrapping_add(1))
            .count()
    }

    #[test]
    fn port_zero_gets_an_unpredictable_port() {
        assert!(ports_in_sequence(IpAddr::from([127, 0, 0, 1])) < 4);
    }

    #[test]
    fn port_zero_gets_an_unpredictable_port_over_ipv6() {
        if bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_err() {
            return;
        }
        assert!(ports_in_sequence("::1".parse().unwrap()) < 4);
    }

    #[test]
    fn an_outgoing_socket_leaves_from_an_unpredictable_port_and_hears_the_reply() {
        let peer = bind(([127, 0, 0, 1], 0)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let target = peer.local_addr().unwrap();
        let mut ports = Vec::new();
        let mut buf = [0u8; 8];
        let sockets: Vec<UdpSocket> = (0..16)
            .map(|_| outgoing((std::net::Ipv4Addr::UNSPECIFIED, 0).into()).expect("open"))
            .collect();
        for socket in &sockets {
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket.send_to(b"q", target).unwrap();
            let (_, from) = peer.recv_from(&mut buf).unwrap();
            peer.send_to(b"a", from).unwrap();
            assert_eq!(socket.recv(&mut buf).unwrap(), 1);
            ports.push(from.port());
        }
        let in_sequence = ports
            .windows(2)
            .filter(|pair| pair[1] == pair[0].wrapping_add(1))
            .count();
        assert!(in_sequence < 4, "{ports:?}");
    }

    #[test]
    fn a_fixed_port_is_kept() {
        let port = bind(([127, 0, 0, 1], 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let socket = bind(([127, 0, 0, 1], port)).expect("bind");
        assert_eq!(socket.local_addr().unwrap().port(), port);
    }

    /// Windows would fail the first receive with a connection reset.
    #[test]
    fn datagram_after_icmp_unreachable_is_received() {
        let server = bind(([127, 0, 0, 1], 0)).expect("bind");
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let closed = bind(([127, 0, 0, 1], 0)).unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        for _ in 0..3 {
            server.send_to(b"late reply", closed_addr).unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));

        let client = bind(([127, 0, 0, 1], 0)).unwrap();
        client
            .send_to(b"query", server.local_addr().unwrap())
            .unwrap();
        let mut buf = [0u8; 16];
        let (n, from) = server.recv_from(&mut buf).expect("질의를 받아야 합니다");
        assert_eq!(&buf[..n], b"query");
        assert_eq!(from, client.local_addr().unwrap());
    }

    /// Callers of `connect` take what arrives as the target's answer without checking the sender.
    #[test]
    fn a_connected_socket_hears_only_its_target() {
        let target = bind(([127, 0, 0, 1], 0)).expect("bind");
        let stranger = bind(([127, 0, 0, 1], 0)).expect("bind");
        let socket = connect(target.local_addr().unwrap()).expect("connect");
        let socket_addr = socket.local_addr().unwrap();
        stranger.send_to(b"stranger", socket_addr).unwrap();
        target.send_to(b"target", socket_addr).unwrap();
        let wait = RecvWait::new(Duration::from_secs(2));
        wait.install(&socket).unwrap();
        let mut buf = [0u8; 16];
        let n = wait
            .recv(&socket, &mut buf)
            .expect("대상이 보낸 데이터그램을 받아야 합니다");
        assert_eq!(
            &buf[..n],
            b"target",
            "대상이 아닌 곳에서 온 데이터그램을 받았습니다"
        );
    }

    /// The datagram loss only shows under CPU load, so this checks what was installed.
    #[test]
    fn recv_wait_keeps_windows_sockets_free_of_receive_timeouts() {
        let socket = bind(([127, 0, 0, 1], 0)).expect("bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(9)))
            .unwrap();
        RecvWait::new(Duration::from_millis(40))
            .install(&socket)
            .unwrap();
        let expected = if cfg!(windows) {
            None
        } else {
            Some(Duration::from_millis(40))
        };
        assert_eq!(socket.read_timeout().unwrap(), expected);
    }

    #[test]
    fn recv_wait_returns_datagram_or_times_out() {
        let socket = bind(([127, 0, 0, 1], 0)).expect("bind");
        let wait = RecvWait::new(Duration::from_millis(50));
        wait.install(&socket).unwrap();
        let mut buf = [0u8; 16];

        let started = std::time::Instant::now();
        let error = wait
            .recv_from(&socket, &mut buf)
            .expect_err("보낸 것이 없으면 한도 뒤에 끝나야 합니다");
        assert!(matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ));
        assert!(started.elapsed() >= Duration::from_millis(40));

        let target = socket.local_addr().unwrap();
        let sender = bind(([127, 0, 0, 1], 0)).unwrap();
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            sender.send_to(b"late", target).unwrap();
        });
        let wait = RecvWait::new(Duration::from_secs(5));
        wait.install(&socket).unwrap();
        let (n, _) = wait
            .recv_from(&socket, &mut buf)
            .expect("기다리는 동안 온 데이터그램을 받아야 합니다");
        assert_eq!(&buf[..n], b"late");
        late.join().unwrap();
    }
}
