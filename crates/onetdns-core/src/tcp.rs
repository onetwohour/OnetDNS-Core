//! TCP connections that read and write only within an absolute deadline. A fixed socket timeout
//! lets a peer sending one byte at a time get a fresh timeout on every read and hold the connection
//! forever, so each read sets the time left until the deadline. A send timeout cannot bound a
//! write even so: BSD restarts it on every wait inside one send, so a peer reading a little at a
//! time keeps a large write going. Writes go through `send_by` instead. A connection watching
//! stop flags checks them every STOP_POLL while waiting, so stopping the server does not wait for
//! the deadline. `start_connect` opens a connection without holding the thread for the handshake.

use std::io::{self, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A stopped connection closes within this. Shorter means more wakeups per waiting connection.
pub const STOP_POLL: Duration = Duration::from_millis(250);

/// Once its server stops, a connection still answers the requests it receives, and closes after
/// this long without one. A client connecting just before the stop sends its query within it.
pub const DRAIN_IDLE: Duration = Duration::from_secs(1);

/// Connections still open this long after their server stopped are closed without waiting further.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(3);

pub trait SocketTimeouts {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    /// [`send_by`] on the socket under any wrapping.
    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> io::Result<usize>;
}

impl SocketTimeouts for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn send_by(&self, bufs: &[IoSlice<'_>], deadline: Instant) -> io::Result<usize> {
        send_by(self, bufs, deadline)
    }
}

/// TimedOut once the deadline has passed.
pub fn time_left(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

/// Sends what the socket takes of `bufs`, waiting for room until `deadline`. TimedOut once the
/// deadline has passed, even with room to spare.
pub fn send_by(stream: &TcpStream, bufs: &[IoSlice<'_>], deadline: Instant) -> io::Result<usize> {
    sys::send_by(stream, bufs, deadline)
}

/// A socket whose writes each end by one deadline, however slowly the peer reads.
pub struct WriteBy<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
    stop: Option<&'a AtomicBool>,
}

impl<'a> WriteBy<'a> {
    pub fn new(stream: &'a TcpStream, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            stop: None,
        }
    }

    /// Ends a write with ConnectionAborted once `flag` is set, checked every STOP_POLL.
    pub fn stop_on(mut self, flag: &'a AtomicBool) -> Self {
        self.stop = Some(flag);
        self
    }

    fn send(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let Some(stop) = self.stop else {
            return send_by(self.stream, bufs, self.deadline);
        };
        loop {
            if stop.load(Ordering::Relaxed) {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let slice = self.deadline.min(Instant::now() + STOP_POLL);
            match send_by(self.stream, bufs, slice) {
                Err(error)
                    if error.kind() == io::ErrorKind::TimedOut
                        && Instant::now() < self.deadline => {}
                result => return result,
            }
        }
    }
}

impl Write for WriteBy<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.send(&[IoSlice::new(buf)])
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.send(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Starts connecting to `addr` and returns at once with a non-blocking socket that child processes
/// do not inherit. The socket turns writable when the connect ends; `connect_done` then tells how.
/// `source` picks the source address, unless it is unspecified.
pub fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<TcpStream> {
    sys::start_connect(addr, source)
}

/// True once the connect `start_connect` began has succeeded, false while it is in progress.
pub fn connect_done(stream: &TcpStream) -> io::Result<bool> {
    if let Some(error) = stream.take_error()? {
        return Err(error);
    }
    match stream.peer_addr() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(false),
        Err(error) => Err(error),
    }
}

/// Like `start_connect`, waiting up to `timeout` for the connect; the stream it returns blocks.
pub(crate) fn connect_from(
    addr: SocketAddr,
    source: SocketAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let stream = start_connect(addr, source)?;
    if timeout.is_zero() || !crate::poll::writable(&stream, timeout)? {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "TCP connect timed out",
        ));
    }
    if !connect_done(&stream)? {
        return Err(io::ErrorKind::NotConnected.into());
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// Makes closing `stream` send a reset instead of a FIN, so this end keeps no TIME_WAIT. Data not
/// yet sent when it closes is dropped.
pub fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
    sys::reset_on_close(stream)
}

#[cfg(unix)]
mod sys {
    use std::io::{self, IoSlice};
    use std::net::{SocketAddr, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::time::Instant;

    use crate::posix;

    pub(super) fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<TcpStream> {
        let family = if addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let kind = libc::SOCK_STREAM;
        // SAFETY: every argument is a plain value.
        let fd = unsafe { libc::socket(family, kind, 0) };
        posix::check(fd)?;
        // SAFETY: the socket was just opened and nothing else owns it; `stream` closes it.
        let stream = unsafe { TcpStream::from_raw_fd(fd) };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            // SAFETY: a live socket.
            posix::check(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })?;
            stream.set_nonblocking(true)?;
        }
        #[cfg(target_vendor = "apple")]
        posix::set_option(&stream, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, 1)?;
        if !source.ip().is_unspecified() {
            // Connect picks the port then and can share it across servers, so ports last longer.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if source.port() == 0 {
                let _ =
                    posix::set_option(&stream, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1);
            }
            posix::bind(&stream, source)?;
        }
        match posix::connect(&stream, addr) {
            Err(error)
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::EINPROGRESS) | Some(libc::EINTR)
                ) =>
            {
                Err(error)
            }
            _ => Ok(stream),
        }
    }

    pub(super) fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
        posix::reset_on_close(stream)
    }

    /// macOS has no MSG_NOSIGNAL. The Rust runtime ignores SIGPIPE, so a closed peer is an EPIPE
    /// error there too.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT;

    /// The send never waits, so only the poll does, and only until the deadline.
    pub(super) fn send_by(
        stream: &TcpStream,
        bufs: &[IoSlice<'_>],
        deadline: Instant,
    ) -> io::Result<usize> {
        // SAFETY: All-zero bits are a valid initial msghdr.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        // IoSlice has the layout of iovec, and sendmsg only reads through the pointer.
        message.msg_iov = bufs.as_ptr().cast_mut().cast();
        message.msg_iovlen = bufs.len() as _;
        loop {
            let left = super::time_left(deadline)?;
            // SAFETY: `message` points at `bufs`, which outlive the call.
            let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const message, SEND_FLAGS) };
            if let Ok(sent) = usize::try_from(sent) {
                return Ok(sent);
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => {}
                io::ErrorKind::WouldBlock => {
                    if !crate::poll::writable(stream, left)? {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
                _ => return Err(error),
            }
        }
    }
}

#[cfg(windows)]
mod sys {
    use std::io::{self, IoSlice, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::windows::io::{AsRawSocket, FromRawSocket, RawSocket};
    use std::time::Instant;

    use crate::winsock;

    const WSAEWOULDBLOCK: i32 = 10035;

    pub(super) fn start_connect(addr: SocketAddr, source: SocketAddr) -> io::Result<TcpStream> {
        let handle = winsock::open(&addr, winsock::SOCK_STREAM, winsock::IPPROTO_TCP)?;
        // SAFETY: the socket was just opened and has no other owner; `stream` closes it.
        let stream = unsafe { TcpStream::from_raw_socket(handle as RawSocket) };
        stream.set_nonblocking(true)?;
        if !source.ip().is_unspecified() {
            winsock::bind(handle, source)?;
        }
        match winsock::connect(handle, addr) {
            Err(error) if error.raw_os_error() != Some(WSAEWOULDBLOCK) => Err(error),
            _ => Ok(stream),
        }
    }

    pub(super) fn reset_on_close(stream: &TcpStream) -> io::Result<()> {
        winsock::reset_on_close(stream.as_raw_socket() as usize)
    }

    /// Windows times out a blocking send as a whole, not each wait inside it.
    pub(super) fn send_by(
        mut stream: &TcpStream,
        bufs: &[IoSlice<'_>],
        deadline: Instant,
    ) -> io::Result<usize> {
        stream.set_write_timeout(Some(super::time_left(deadline)?))?;
        stream.write_vectored(bufs)
    }
}

/// The deadline covers all work on the connection, not one read, until set_deadline moves it or a
/// request awaited with await_request starts arriving. Past it, reads and writes fail with
/// TimedOut; once a stop flag is set, with ConnectionAborted. With no flag to watch, the whole
/// remaining time goes into one wait.
pub struct DeadlineTcp<S = TcpStream> {
    stream: S,
    deadline: Instant,
    /// Any set flag ends pending reads and writes.
    stop: Vec<Arc<AtomicBool>>,
    drain: Option<Arc<AtomicBool>>,
    /// Whether anything was read since the deadline was last set.
    received: bool,
    /// When the deadline was last set.
    since: Instant,
    /// While waiting for a request: the time it has from its first byte.
    request: Option<Duration>,
}

impl DeadlineTcp {
    pub fn connect(addr: SocketAddr, deadline: Instant) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, time_left(deadline)?)?;
        Ok(Self::new(stream, deadline))
    }
}

impl<S> DeadlineTcp<S> {
    pub fn new(stream: S, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            stop: Vec::new(),
            drain: None,
            received: false,
            since: Instant::now(),
            request: None,
        }
    }

    /// Adds another stop flag; a connection can watch several, such as the server's and its
    /// listener's.
    pub fn stop_on(mut self, flag: Arc<AtomicBool>) -> Self {
        self.stop.push(flag);
        self
    }

    /// Once `flag` is set, a read that has received nothing since the deadline was last set ends
    /// DRAIN_IDLE after that, as if the deadline had passed there. A request that has started
    /// arriving is read under the deadline, and writes keep it too, so a closing message still
    /// goes out.
    pub fn drain_on(mut self, flag: Arc<AtomicBool>) -> Self {
        self.drain = Some(flag);
        self
    }

    /// For the next exchange after finishing one.
    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
        self.received = false;
        self.since = Instant::now();
        self.request = None;
    }

    /// For waiting on the next request after finishing one: the connection may stay idle until
    /// `idle_until`, which a server advertises to clients, and the request has `request` from its
    /// first byte.
    pub fn await_request(&mut self, idle_until: Instant, request: Duration) {
        self.set_deadline(idle_until);
        self.request = Some(request);
    }

    /// Whether the deadline passed with nothing read since it was set. With the deadline set to
    /// wait for the next request, that is a connection that went idle; a peer that stalls
    /// mid-request sent something, so it does not count.
    pub fn idle_expired(&self) -> bool {
        !self.received && Instant::now() >= self.read_deadline()
    }

    pub fn get_ref(&self) -> &S {
        &self.stream
    }

    /// Drops the deadline and stop flags.
    pub fn into_inner(self) -> S {
        self.stream
    }

    fn stopped(&self) -> bool {
        self.stop.iter().any(|flag| flag.load(Ordering::Relaxed))
    }

    fn read_deadline(&self) -> Instant {
        match &self.drain {
            Some(flag) if !self.received && flag.load(Ordering::Relaxed) => {
                self.deadline.min(self.since + DRAIN_IDLE)
            }
            _ => self.deadline,
        }
    }

    fn watching(&self) -> bool {
        !self.stop.is_empty() || self.drain.is_some()
    }
}

impl<S: SocketTimeouts> DeadlineTcp<S> {
    /// Timeout for this wait; an error if stopped or past `deadline`.
    fn wait(&self, deadline: Instant) -> io::Result<Duration> {
        if self.stopped() {
            // read_exact and write_all retry Interrupted forever, so stopping reports an error that
            // ends them.
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let left = time_left(deadline)?;
        Ok(if self.watching() {
            left.min(STOP_POLL)
        } else {
            left
        })
    }
}

/// The next wait reports a passed deadline or a stop, so neither depends on how this one ended.
fn waits_again(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

impl<S: Read + SocketTimeouts> Read for DeadlineTcp<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let wait = self.wait(self.read_deadline())?;
            self.stream.set_read_timeout(Some(wait))?;
            match self.stream.read(buf) {
                Err(error) if waits_again(&error) => {}
                result => {
                    if matches!(result, Ok(n) if n > 0) {
                        if let Some(request) = self.request.take() {
                            self.deadline = Instant::now() + request;
                        }
                        self.received = true;
                    }
                    return result;
                }
            }
        }
    }
}

impl<S: Write + SocketTimeouts> Write for DeadlineTcp<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let wait = self.wait(self.deadline)?;
            match self
                .stream
                .send_by(&[IoSlice::new(buf)], Instant::now() + wait)
            {
                Err(error) if waits_again(&error) => {}
                result => return result,
            }
        }
    }

    /// No timeout: TCP flush does not wait, and writes enforce the deadline.
    fn flush(&mut self) -> io::Result<()> {
        if self.stopped() {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    const ANY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

    fn assert_connects_without_waiting(listener: TcpListener) {
        let any: SocketAddr = match listener.local_addr().unwrap() {
            SocketAddr::V4(_) => ANY,
            SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let started = Instant::now();
        let stream = start_connect(listener.local_addr().unwrap(), any).unwrap();
        assert!(started.elapsed() < Duration::from_millis(100));
        assert!(crate::poll::writable(&stream, Duration::from_secs(5)).unwrap());
        assert!(connect_done(&stream).unwrap(), "연결이 끝나지 않았습니다");
        listener.accept().unwrap();
    }

    #[test]
    fn ipv4_connect_completes_without_blocking_the_caller() {
        assert_connects_without_waiting(TcpListener::bind("127.0.0.1:0").unwrap());
    }

    #[test]
    fn ipv6_connect_completes_without_blocking_the_caller() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        assert_connects_without_waiting(listener);
    }

    #[test]
    fn connect_uses_the_configured_source_address() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = listener.local_addr().unwrap();
        let source: SocketAddr = (Ipv4Addr::new(127, 0, 0, 2), 0).into();
        let stream = connect_from(target, source, Duration::from_secs(3)).unwrap();
        let (_, peer) = listener.accept().unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::new(127, 0, 0, 2));
        assert_eq!(
            stream.local_addr().unwrap().ip(),
            Ipv4Addr::new(127, 0, 0, 2)
        );

        connect_from(target, ANY, Duration::from_secs(3)).unwrap();
        let (_, peer) = listener.accept().unwrap();
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn a_stream_that_resets_on_close_resets_its_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        reset_on_close(&client).unwrap();
        drop(client);
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let read = server.read(&mut [0u8; 1]);
        assert!(
            matches!(&read, Err(error) if error.kind() == io::ErrorKind::ConnectionReset),
            "닫힌 연결이 RST 로 끝나지 않았습니다: {read:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_signal_does_not_fail_a_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let wait = Duration::from_millis(200);
        let reader = std::thread::spawn(move || {
            DeadlineTcp::new(server, Instant::now() + wait).read(&mut [0; 1])
        });
        crate::test_sockets::interrupt(&reader, wait * 20);
        let error = reader.join().unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn connect_to_a_closed_port_fails_without_waiting_out_the_timeout() {
        let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        for source in [ANY, (Ipv4Addr::new(127, 0, 0, 2), 0).into()] {
            let started = Instant::now();
            // Windows retries a refused connect for about two seconds before giving up.
            assert!(connect_from(
                (Ipv4Addr::LOCALHOST, port).into(),
                source,
                Duration::from_secs(10)
            )
            .is_err());
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "거절된 연결을 시간 초과까지 기다렸습니다"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    /// Otherwise a restarted server's child holds the connection and its port.
    fn a_connected_socket_is_not_inherited_by_children() {
        use std::os::fd::AsRawFd;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = start_connect(listener.local_addr().unwrap(), ANY).unwrap();
        // SAFETY: a live socket.
        let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0, "fcntl(F_GETFD) 실패");
        assert_ne!(
            flags & libc::FD_CLOEXEC,
            0,
            "연결 소켓이 exec 시 자식에게 상속됩니다"
        );
    }

    #[cfg(windows)]
    #[test]
    /// Otherwise a restarted server's child holds the connection and its port.
    fn a_connected_socket_is_not_inherited_by_children() {
        use std::os::windows::io::AsRawSocket;

        const HANDLE_FLAG_INHERIT: u32 = 0x01;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetHandleInformation(handle: usize, flags: *mut u32) -> i32;
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = start_connect(listener.local_addr().unwrap(), ANY).unwrap();
        let mut flags = 0u32;
        // SAFETY: a live socket handle and a flags slot that outlives the call.
        let ok = unsafe { GetHandleInformation(stream.as_raw_socket() as usize, &mut flags) };
        assert_ne!(ok, 0, "GetHandleInformation 실패");
        assert_eq!(
            flags & HANDLE_FLAG_INHERIT,
            0,
            "연결 소켓이 CreateProcess로 자식에게 상속됩니다"
        );
    }

    /// Accepts, then sends ten bytes, one every 30 ms.
    fn slow_drip_peer() -> (SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for byte in 0..10 {
                if stream.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        (addr, peer)
    }

    #[test]
    fn slow_drip_cannot_extend_the_deadline() {
        let (addr, peer) = slow_drip_peer();
        let started = Instant::now();
        let mut stream = DeadlineTcp::connect(addr, started + Duration::from_millis(120)).unwrap();
        let mut bytes = [0u8; 10];
        let error = stream.read_exact(&mut bytes).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(500));
        peer.join().unwrap();
    }

    #[test]
    /// The shortened waits must not run past the deadline.
    fn slow_drip_cannot_extend_the_deadline_while_watching_stop() {
        let (addr, peer) = slow_drip_peer();
        let started = Instant::now();
        let mut stream = DeadlineTcp::connect(addr, started + Duration::from_millis(120))
            .unwrap()
            .stop_on(Arc::new(AtomicBool::new(false)));
        let mut bytes = [0u8; 10];
        let error = stream.read_exact(&mut bytes).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(500));
        peer.join().unwrap();
    }

    /// `write` sends 64 MiB with 500 ms to go while the peer reads 256 KiB every 25 ms, so no wait
    /// for room runs long and only a deadline on the whole write ends it in time. Windows loopback
    /// takes the whole write at once.
    #[cfg(unix)]
    fn assert_a_slow_reader_cannot_stretch(
        write: impl FnOnce(TcpStream, Instant, &[u8]) -> io::Result<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let reader = std::thread::spawn(move || {
            let mut chunk = vec![0u8; 256 * 1024];
            while matches!(peer.read(&mut chunk), Ok(1..)) {
                std::thread::sleep(Duration::from_millis(25));
            }
        });
        let started = Instant::now();
        let written = write(
            server,
            started + Duration::from_millis(500),
            &vec![0u8; 64 * 1024 * 1024],
        );
        let took = started.elapsed();
        reader.join().unwrap();
        assert!(
            matches!(&written, Err(error) if error.kind() == io::ErrorKind::TimedOut)
                && took < Duration::from_secs(3),
            "조금씩 읽는 상대가 쓰기를 기한 뒤로 늘림: {written:?}, {took:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_slow_reader_cannot_stretch_a_write_past_the_deadline() {
        assert_a_slow_reader_cannot_stretch(|server, deadline, data| {
            DeadlineTcp::new(server, deadline).write_all(data)
        });
        assert_a_slow_reader_cannot_stretch(|server, deadline, data| {
            WriteBy::new(&server, deadline).write_all(data)
        });
    }

    #[test]
    fn a_socket_timeout_ending_before_the_deadline_waits_again() {
        // Times out once before the deadline, as a socket timeout can.
        struct EarlyTimeout(bool);
        impl Read for EarlyTimeout {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if std::mem::take(&mut self.0) {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                buf[0] = 7;
                Ok(1)
            }
        }
        impl SocketTimeouts for EarlyTimeout {
            fn set_read_timeout(&self, _: Option<Duration>) -> io::Result<()> {
                Ok(())
            }
            fn send_by(&self, _: &[IoSlice<'_>], _: Instant) -> io::Result<usize> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut stream = DeadlineTcp::new(EarlyTimeout(true), deadline);
        let mut byte = [0u8; 1];
        assert_eq!(stream.read(&mut byte).unwrap(), 1);
        assert_eq!(byte, [7]);
    }

    #[test]
    fn stop_ends_a_blocked_read_before_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let mut stream = DeadlineTcp::new(server, Instant::now() + Duration::from_secs(30))
            .stop_on(Arc::new(AtomicBool::new(false)))
            .stop_on(stop.clone());
        let reader = std::thread::spawn(move || {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).unwrap_err().kind()
        });
        std::thread::sleep(Duration::from_millis(20));
        let started = Instant::now();
        stop.store(true, Ordering::Release);
        assert_eq!(reader.join().unwrap(), io::ErrorKind::ConnectionAborted);
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
    }

    #[test]
    /// A response to a peer that stopped reading ends soon after the stop, not at its deadline.
    fn stop_ends_a_blocked_write_before_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let writer = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut stream = WriteBy::new(&server, deadline).stop_on(&flag);
            let chunk = vec![0u8; 1 << 20];
            loop {
                if let Err(error) = stream.write_all(&chunk) {
                    return error.kind();
                }
            }
        });
        std::thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        stop.store(true, Ordering::Release);
        assert_eq!(writer.join().unwrap(), io::ErrorKind::ConnectionAborted);
        assert!(started.elapsed() < Duration::from_secs(1));
        drop(client);
    }

    #[test]
    /// The stop error must not be one that read_exact and write_all retry.
    fn stop_is_terminal_for_read_write_and_flush() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut stream = DeadlineTcp::new(server, Instant::now() + Duration::from_secs(30))
            .stop_on(Arc::new(AtomicBool::new(true)));
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            stream.write(&[0]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            stream.flush().unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        drop(client);
    }

    #[test]
    fn watching_stop_still_waits_for_late_data() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            std::thread::sleep(STOP_POLL * 2);
            stream.write_all(b"late").unwrap();
        });
        let mut stream = DeadlineTcp::connect(addr, Instant::now() + Duration::from_secs(5))
            .unwrap()
            .stop_on(Arc::new(AtomicBool::new(false)));
        let mut bytes = [0u8; 4];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"late");
        peer.join().unwrap();
    }

    #[test]
    /// A connection waiting for its next request closes soon after draining starts, unless the
    /// request has started arriving: that one is read to the end, past DRAIN_IDLE.
    fn draining_ends_only_an_idle_wait() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let idle_client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (idle_server, _) = listener.accept().unwrap();
        let mut busy_client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (busy_server, _) = listener.accept().unwrap();

        let drain = Arc::new(AtomicBool::new(true));
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut idle = DeadlineTcp::new(idle_server, deadline).drain_on(drain.clone());
        let mut busy = DeadlineTcp::new(busy_server, deadline).drain_on(drain);

        busy_client.write_all(&[1]).unwrap();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(DRAIN_IDLE + STOP_POLL);
            busy_client.write_all(&[2]).unwrap();
            busy_client
        });
        let started = Instant::now();
        let mut request = [0u8; 2];
        busy.read_exact(&mut request).unwrap();
        assert_eq!(request, [1, 2]);
        assert!(started.elapsed() >= DRAIN_IDLE);

        assert!(idle.read(&mut [0u8; 1]).is_err());
        assert!(idle.idle_expired());
        idle.write_all(&[0]).expect("the drain must not end writes");
        assert!(started.elapsed() < DRAIN_IDLE * 3);
        drop(idle_client);
        drop(sender.join().unwrap());
    }

    #[test]
    /// Treating a peer that sent part of a request as idle would hide a stalled request among
    /// normal closes.
    fn idle_expiry_requires_silence_since_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let wait = Duration::from_millis(100);
        let mut stream = DeadlineTcp::new(server, Instant::now() + wait)
            .stop_on(Arc::new(AtomicBool::new(false)));
        assert!(stream.read(&mut [0u8; 1]).is_err());
        assert!(
            stream.idle_expired(),
            "아무것도 받지 못한 대기를 쉬다가 끝난 것으로 보지 않았습니다"
        );

        client.write_all(&[1]).unwrap();
        stream.set_deadline(Instant::now() + wait);
        assert!(stream.read_exact(&mut [0u8; 2]).is_err());
        assert!(
            !stream.idle_expired(),
            "요청 일부를 받은 대기를 쉬다가 끝난 것으로 보았습니다"
        );

        stream.set_deadline(Instant::now() + wait);
        assert!(stream.read(&mut [0u8; 1]).is_err());
        assert!(
            stream.idle_expired(),
            "데드라인을 다시 잡았는데 앞 대기에서 받은 기록이 남았습니다"
        );
        drop(client);
    }

    #[test]
    /// A server advertises its idle limit to clients, so the limit ends where a request starts
    /// arriving, and the request has its own time from that byte.
    fn an_awaited_request_gets_its_time_from_its_first_byte() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut stream = DeadlineTcp::new(server, Instant::now());
        // Only the ratios matter: the first byte comes within the idle limit, the second after both
        // the idle limit and the request time counted from the start, and the request time runs
        // out well before it would counted from the second byte.
        let started = Instant::now();
        let ms = Duration::from_millis;
        stream.await_request(started + ms(400), ms(600));
        let sender = std::thread::spawn(move || {
            std::thread::sleep(ms(200));
            client.write_all(&[1]).unwrap();
            std::thread::sleep(ms(500));
            client.write_all(&[2]).unwrap();
            client
        });
        let mut request = [0u8; 2];
        stream
            .read_exact(&mut request)
            .expect("유휴 한도 안에 시작한 요청을 첫 바이트 전부터 잰 시간으로 끊었습니다");
        assert_eq!(request, [1, 2]);
        assert!(stream.read(&mut [0u8; 1]).is_err());
        assert!(!stream.idle_expired());
        assert!(
            started.elapsed() < ms(1050),
            "요청 시간을 첫 바이트가 아니라 마지막 바이트부터 쟀습니다"
        );

        stream.await_request(Instant::now() + ms(100), Duration::from_secs(30));
        assert!(stream.read(&mut [0u8; 1]).is_err());
        assert!(
            stream.idle_expired(),
            "아무것도 오지 않은 대기를 쉬다가 끝난 것으로 보지 않았습니다"
        );
        drop(sender.join().unwrap());
    }

    #[test]
    fn connect_refuses_a_spent_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let error = DeadlineTcp::connect(listener.local_addr().unwrap(), Instant::now())
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
