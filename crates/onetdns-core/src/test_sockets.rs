//! Loopback sockets for tests, with deadlines. Tests exchange real bytes with the code under test,
//! and without a deadline a defect that leaves both ends waiting hangs the test until the CI time
//! limit, with nothing to say which test or why.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::LazyLock;
use std::time::Duration;

use crate::upstream;

/// Past it, a stalled peer fails the test instead of hanging it. It outlasts the slowest exchange
/// the tests make: a password check in a debug build on a busy machine.
const DEADLINE: Duration = Duration::from_secs(60);

/// A connection whose reads and writes fail past `DEADLINE`. A test that needs a shorter one sets
/// it again on the returned socket.
pub fn deadline_connect(addr: impl ToSocketAddrs) -> TcpStream {
    arm(TcpStream::connect(addr).expect("connecting to the test peer"))
}

/// The next connection, armed like `deadline_connect`'s. Panics when none comes within `DEADLINE`,
/// as when the peer failed before it connected.
pub fn deadline_accept(listener: &TcpListener) -> TcpStream {
    let waiting = crate::poll::readable(listener, DEADLINE).expect("waiting for the test peer");
    assert!(waiting, "the test peer did not connect");
    arm(listener.accept().expect("accepting the test peer").0)
}

/// A loopback peer for one connection: it sends `response` once the request starts arriving, and
/// reads the rest until the caller closes.
pub fn answer_once(response: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("binding the test peer");
    let addr = listener.local_addr().expect("the test peer's address");
    std::thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let mut request = [0u8; 4096];
        if stream.read(&mut request).is_ok() {
            let _ = stream.write_all(response);
        }
        while stream.read(&mut request).is_ok_and(|read| read > 0) {}
    });
    addr
}

/// A TCP listener and a UDP socket on one loopback port, below the ranges systems assign ports
/// from, so a server can bind it once they are dropped.
pub fn tcp_udp_pair() -> (TcpListener, UdpSocket, SocketAddr) {
    // Odd, to try each of the 16,384 ports before one again; large, to step over reserved blocks.
    const STRIDE: u16 = 10_125;
    static NEXT: LazyLock<AtomicU16> =
        LazyLock::new(|| AtomicU16::new(u16::from_ne_bytes(crate::random_array())));

    for _ in 0..0x4000 {
        let port = 0x4000 | (NEXT.fetch_add(STRIDE, Ordering::Relaxed) & 0x3FFF);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        match TcpListener::bind(addr).and_then(|tcp| Ok((tcp, crate::udp::bind(addr)?))) {
            Ok((tcp, udp)) => return (tcp, udp, addr),
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                ) => {}
            Err(error) => panic!("binding {addr}: {error}"),
        }
    }
    panic!("no loopback port is free for both TCP and UDP");
}

/// The address of a `tcp_udp_pair`, released for a server to bind.
pub fn free_addr() -> SocketAddr {
    tcp_udp_pair().2
}

/// Lowers the soft descriptor limit to 128 at most, so that 32 sockets take every upstream place.
/// The process reads the limit once, at its first upstream socket.
#[cfg(unix)]
pub fn lower_descriptor_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit and setrlimit only read and write the struct passed.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
        limit.rlim_cur = limit.rlim_cur.min(128);
        assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
    }
}

/// Takes every place left for an upstream socket.
pub fn every_upstream_place() -> Vec<upstream::Socket<UdpSocket>> {
    let source = (Ipv4Addr::UNSPECIFIED, 0).into();
    let mut held = Vec::new();
    loop {
        match upstream::udp(source) {
            Ok(socket) => held.push(socket),
            Err(error) if error.kind() == ErrorKind::QuotaExceeded => return held,
            Err(error) => panic!("opening an upstream socket: {error}"),
        }
    }
}

/// Interrupts whatever `waiter` waits for every 10 ms, until it ends or `limit` passes.
#[cfg(unix)]
pub fn interrupt<T>(waiter: &std::thread::JoinHandle<T>, limit: Duration) {
    use std::os::unix::thread::JoinHandleExt;

    extern "C" fn ignore(_: libc::c_int) {}
    // SAFETY: a handler that does nothing, for a signal no other test sends. Without SA_RESTART,
    // whatever the thread waits for fails with EINTR when it runs.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = ignore as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut());
    }
    let until = std::time::Instant::now() + limit;
    while !waiter.is_finished() && std::time::Instant::now() < until {
        // SAFETY: the thread is not joined yet, so its ID is still valid.
        unsafe { libc::pthread_kill(waiter.as_pthread_t(), libc::SIGUSR1) };
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn arm(stream: TcpStream) -> TcpStream {
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    stream.set_write_timeout(Some(DEADLINE)).unwrap();
    stream
}
