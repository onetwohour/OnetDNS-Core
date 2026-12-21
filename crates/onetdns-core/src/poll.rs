use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[cfg(unix)]
type Entry = libc::pollfd;

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct Entry {
    fd: usize,
    events: i16,
    revents: i16,
}

#[cfg(windows)]
const POLLRDNORM: i16 = 0x0100;
#[cfg(windows)]
const POLLWRNORM: i16 = 0x0010;

/// An error state, which ends a wait whatever the socket was watched for; the next call reports it.
#[cfg(unix)]
const FAILED: i16 = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
#[cfg(windows)]
const FAILED: i16 = 0x0001 | 0x0002 | 0x0004;

#[cfg(windows)]
#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAPoll(fds: *mut Entry, count: u32, timeout_ms: i32) -> i32;
}

#[cfg(unix)]
pub use std::os::fd::AsFd as AsSocket;
#[cfg(windows)]
pub use std::os::windows::io::AsSocket;

/// What a wait watches a socket for. An error state ends the wait either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interest {
    Read,
    Write,
}

#[cfg(unix)]
fn entry(fd: std::os::fd::RawFd, interest: Interest) -> Entry {
    libc::pollfd {
        fd,
        events: match interest {
            Interest::Read => libc::POLLIN,
            Interest::Write => libc::POLLOUT,
        },
        revents: 0,
    }
}

#[cfg(windows)]
fn entry(socket: std::os::windows::io::RawSocket, interest: Interest) -> Entry {
    Entry {
        fd: socket as usize,
        events: match interest {
            Interest::Read => POLLRDNORM,
            Interest::Write => POLLWRNORM,
        },
        revents: 0,
    }
}

#[cfg(unix)]
fn watch(socket: &(impl AsSocket + ?Sized), interest: Interest) -> Entry {
    use std::os::fd::AsRawFd;
    entry(socket.as_fd().as_raw_fd(), interest)
}

#[cfg(windows)]
fn watch(socket: &(impl AsSocket + ?Sized), interest: Interest) -> Entry {
    use std::os::windows::io::AsRawSocket;
    entry(socket.as_socket().as_raw_socket(), interest)
}

/// How many entries became ready in time.
fn poll(entries: &mut [Entry], timeout: Duration) -> io::Result<usize> {
    if entries.is_empty() {
        std::thread::sleep(timeout);
        return Ok(0);
    }
    let started = Instant::now();
    let mut millis = poll_millis(timeout);
    loop {
        // SAFETY: the entries are borrowed for the whole call and hold plain descriptor numbers.
        #[cfg(unix)]
        let ready =
            unsafe { libc::poll(entries.as_mut_ptr(), entries.len() as libc::nfds_t, millis) };
        // SAFETY: as above.
        #[cfg(windows)]
        let ready = unsafe { WSAPoll(entries.as_mut_ptr(), entries.len() as u32, millis) };
        if let Ok(ready) = usize::try_from(ready) {
            return Ok(ready);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        millis = poll_millis(timeout.saturating_sub(started.elapsed()));
    }
}

/// Returns true when the socket became readable in time. An error state counts as readable; the
/// call that follows reports it.
///
/// Unlike a receive timeout or a non-blocking socket, waiting this way leaves the socket's options
/// alone. A listening socket handed to another process shares those options with it.
#[cfg(unix)]
pub fn readable(socket: &impl std::os::fd::AsRawFd, timeout: Duration) -> io::Result<bool> {
    poll(&mut [entry(socket.as_raw_fd(), Interest::Read)], timeout).map(|ready| ready > 0)
}

#[cfg(windows)]
pub fn readable(
    socket: &impl std::os::windows::io::AsRawSocket,
    timeout: Duration,
) -> io::Result<bool> {
    poll(
        &mut [entry(socket.as_raw_socket(), Interest::Read)],
        timeout,
    )
    .map(|ready| ready > 0)
}

/// Like `readable`, for room to write; a connect in progress ends with this.
pub(crate) fn writable(socket: &impl AsSocket, timeout: Duration) -> io::Result<bool> {
    poll(&mut [watch(socket, Interest::Write)], timeout).map(|ready| ready > 0)
}

/// Sockets `any_ready` watches at most.
pub const MAX_WATCHED: usize = 8;

/// Like `readable`, for several sockets at once, each watched for its own interest: true when any
/// became ready in time.
pub fn any_ready<'a>(
    sockets: impl IntoIterator<Item = (&'a dyn AsSocket, Interest)>,
    timeout: Duration,
) -> io::Result<bool> {
    let mut entries = [Entry {
        fd: 0 as _,
        events: 0,
        revents: 0,
    }; MAX_WATCHED];
    let mut count = 0;
    for (socket, interest) in sockets {
        *entries.get_mut(count).ok_or(io::ErrorKind::InvalidInput)? = watch(socket, interest);
        count += 1;
    }
    poll(&mut entries[..count], timeout).map(|ready| ready > 0)
}

/// Waits on any number of sockets. It keeps its buffer between waits, so a wait allocates nothing
/// once the set has been as large before.
#[derive(Default)]
pub struct PollSet {
    entries: Vec<Entry>,
}

impl PollSet {
    /// Waits until one of `sockets` is ready for what it is watched for, or `timeout` passes.
    /// `ready(i)` then tells whether the `i`th was; an error state counts as ready.
    pub fn wait<'a>(
        &mut self,
        sockets: impl IntoIterator<Item = (&'a dyn AsSocket, Interest)>,
        timeout: Duration,
    ) -> io::Result<()> {
        self.entries.clear();
        self.entries.extend(
            sockets
                .into_iter()
                .map(|(socket, interest)| watch(socket, interest)),
        );
        let result = poll(&mut self.entries, timeout);
        if result.is_err() {
            self.entries.clear();
        }
        result.map(drop)
    }

    pub fn ready(&self, index: usize) -> bool {
        self.entries
            .get(index)
            .is_some_and(|entry| entry.revents & (entry.events | FAILED) != 0)
    }
}

/// Spacing between the waits of a `PacedPoll`, per socket the last one watched: ten times what a
/// wait costs a socket on the slowest platform, WSAPoll, so waiting takes under a tenth of the
/// loop's time.
const PACE_PER_SOCKET: Duration = Duration::from_micros(4);

/// A `PollSet` for a loop that watches every connection it serves. Each byte a peer sends can wake
/// such a loop, and each wait costs time in proportion to the sockets it watches, so a wait starts
/// no sooner than `PACE_PER_SOCKET` a socket after the previous one began; what arrives meanwhile
/// is handled after the next. A wait the OS refuses sleeps its timeout instead, and every socket
/// then counts as ready, so the loop tries each without blocking.
#[derive(Default)]
pub struct PacedPoll {
    set: PollSet,
    /// When the last wait began, and how many sockets it watched.
    last: Option<(Instant, u32)>,
    failed: bool,
}

impl PacedPoll {
    /// Returns the error of a wait the OS refused, for the caller to record.
    pub fn wait<'a>(
        &mut self,
        sockets: impl IntoIterator<Item = (&'a dyn AsSocket, Interest)>,
        timeout: Duration,
    ) -> io::Result<()> {
        if let Some((began, watched)) = self.last {
            let due = began + PACE_PER_SOCKET * watched;
            let now = Instant::now();
            if due > now {
                std::thread::sleep(due - now);
            }
        }
        let began = Instant::now();
        let result = self.set.wait(sockets, timeout);
        let watched = u32::try_from(self.set.entries.len()).unwrap_or(u32::MAX);
        self.last = Some((began, watched));
        self.failed = result.is_err();
        if self.failed {
            std::thread::sleep(timeout);
        }
        result
    }

    pub fn ready(&self, index: usize) -> bool {
        self.failed || self.set.ready(index)
    }
}

/// A loopback socket a thread waits on along with its others, so that another thread can end the
/// wait with `ring`. Only loopback reaches it, so a forged datagram can only end a wait early.
pub struct Bell {
    socket: UdpSocket,
    addr: SocketAddr,
}

impl Bell {
    /// Also opens the socket `ring` sends from, so a bell that exists can be rung.
    pub fn new() -> io::Result<Self> {
        if RINGER.get().is_none() {
            let ringer = crate::udp::bind((Ipv4Addr::LOCALHOST, 0))?;
            RINGER.get_or_init(|| ringer);
        }
        let socket = crate::udp::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        let addr = socket.local_addr()?;
        Ok(Bell { socket, addr })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Reads the rings that ended a wait, so the next wait blocks again.
    pub fn drain(&self) {
        let mut buf = [0u8; 8];
        for _ in 0..64 {
            if self.socket.recv_from(&mut buf).is_err() {
                break;
            }
        }
    }
}

static RINGER: OnceLock<UdpSocket> = OnceLock::new();

/// Ends the wait of the thread holding the `Bell` at `addr`.
pub fn ring(addr: SocketAddr) {
    if let Some(ringer) = RINGER.get() {
        let _ = ringer.send_to(&[0], addr);
    }
}

/// Rounds up, so a short timeout does not become a zero-length poll that never waits.
pub fn poll_millis(timeout: Duration) -> i32 {
    i32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(i32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn waits_for_a_datagram_and_times_out_without_one() {
        let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let started = Instant::now();
        assert!(!readable(&socket, Duration::from_millis(30)).unwrap());
        assert!(started.elapsed() >= Duration::from_millis(25));

        let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        sender.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        assert!(readable(&socket, Duration::from_secs(5)).unwrap());
    }

    #[test]
    fn any_ready_wakes_for_any_watched_socket() {
        let quiet = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let busy = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let reading = |sockets: &[&UdpSocket], timeout| {
            any_ready(
                sockets
                    .iter()
                    .map(|socket| (*socket as &dyn AsSocket, Interest::Read)),
                timeout,
            )
        };
        let started = Instant::now();
        assert!(!reading(&[&quiet, &busy], Duration::from_millis(30)).unwrap());
        assert!(started.elapsed() >= Duration::from_millis(25));

        let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        sender.send_to(b"x", busy.local_addr().unwrap()).unwrap();
        assert!(reading(&[&quiet, &busy], Duration::from_secs(5)).unwrap());

        assert!(
            reading(&[&quiet; MAX_WATCHED + 1], Duration::ZERO).is_err(),
            "감시 상한을 넘는 소켓 목록을 받았습니다"
        );
    }

    #[test]
    fn a_write_interest_wakes_for_room_to_write_and_a_read_one_does_not() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _accepted = listener.accept().unwrap();
        assert!(writable(&stream, Duration::from_secs(5)).unwrap());
        let started = Instant::now();
        assert!(!any_ready(
            [(&stream as &dyn AsSocket, Interest::Read)],
            Duration::from_millis(30)
        )
        .unwrap());
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert!(any_ready(
            [(&stream as &dyn AsSocket, Interest::Write)],
            Duration::from_secs(5)
        )
        .unwrap());
    }

    fn reading(socket: &UdpSocket) -> (&dyn AsSocket, Interest) {
        (socket, Interest::Read)
    }

    #[test]
    fn a_poll_set_tells_which_socket_woke_it_and_a_bell_ends_its_wait() {
        let sockets: Vec<_> = (0..MAX_WATCHED * 4)
            .map(|_| crate::udp::bind(([127, 0, 0, 1], 0)).unwrap())
            .collect();
        let mut set = PollSet::default();
        let started = Instant::now();
        set.wait(sockets.iter().map(reading), Duration::from_millis(30))
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert!((0..sockets.len()).all(|i| !set.ready(i)));

        let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let last = sockets.len() - 1;
        sender
            .send_to(b"x", sockets[last].local_addr().unwrap())
            .unwrap();
        set.wait(sockets.iter().map(reading), Duration::from_secs(5))
            .unwrap();
        assert!(set.ready(last), "데이터가 온 소켓을 알려 주지 않았습니다");
        assert!(
            (0..last).all(|i| !set.ready(i)),
            "조용한 소켓을 깨어난 것으로 보았습니다"
        );

        let bell = Bell::new().unwrap();
        let addr = bell.addr();
        let ringer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            ring(addr);
        });
        let started = Instant::now();
        set.wait([reading(bell.socket())], Duration::from_secs(5))
            .unwrap();
        assert!(
            set.ready(0) && started.elapsed() < Duration::from_secs(2),
            "ring 으로 보낸 데이터그램이 기다림을 끝내야 합니다"
        );
        ringer.join().unwrap();
        bell.drain();
        set.wait([reading(bell.socket())], Duration::ZERO).unwrap();
        assert!(
            !set.ready(0),
            "drain 으로 비운 Bell 은 다시 깨우지 않아야 합니다"
        );
    }

    #[test]
    fn a_poll_set_watches_each_socket_for_its_own_interest() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _accepted = listener.accept().unwrap();
        let quiet = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let mut set = PollSet::default();
        set.wait(
            [
                reading(&quiet),
                (&stream as &dyn AsSocket, Interest::Read),
                (&stream as &dyn AsSocket, Interest::Write),
            ],
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(set.ready(2), "쓸 자리가 생긴 연결을 알려 주지 않았습니다");
        assert!(
            !set.ready(0) && !set.ready(1),
            "읽을 것이 없는 소켓을 깨어난 것으로 보았습니다"
        );
    }

    #[test]
    /// A peer that keeps a socket readable would otherwise wake every wait at once.
    fn a_paced_wait_starts_no_sooner_than_its_pace_after_the_last() {
        let sockets: Vec<_> = (0..256)
            .map(|_| crate::udp::bind(([127, 0, 0, 1], 0)).unwrap())
            .collect();
        let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        sender
            .send_to(b"x", sockets[0].local_addr().unwrap())
            .unwrap();
        let mut poll = PacedPoll::default();
        let started = Instant::now();
        for _ in 0..2 {
            poll.wait(sockets.iter().map(reading), Duration::from_secs(5))
                .unwrap();
            assert!(poll.ready(0) && !poll.ready(1));
        }
        assert!(
            started.elapsed() >= PACE_PER_SOCKET * 256,
            "앞 대기가 지켜본 소켓 수만큼 쉬지 않고 다시 기다렸습니다: {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn signals_during_a_wait_do_not_start_its_timeout_over() {
        use std::os::unix::thread::JoinHandleExt;

        extern "C" fn ignore(_: libc::c_int) {}
        // SAFETY: a handler that does nothing, for a signal no other test sends. Whenever a handler
        // runs, poll fails with EINTR, SA_RESTART or not.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = ignore as *const () as libc::sighandler_t;
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut());
        }
        let timeout = Duration::from_millis(200);
        let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let waiter = std::thread::spawn(move || {
            let started = Instant::now();
            assert!(!readable(&socket, timeout).unwrap());
            started.elapsed()
        });
        // A wait that starts over at each signal is still waiting when these stop.
        let until = Instant::now() + timeout * 20;
        while !waiter.is_finished() && Instant::now() < until {
            // SAFETY: the thread is not joined yet, so its ID is still valid.
            unsafe { libc::pthread_kill(waiter.as_pthread_t(), libc::SIGUSR1) };
            std::thread::sleep(Duration::from_millis(10));
        }
        let waited = waiter.join().unwrap();
        assert!(
            waited < timeout * 10,
            "신호가 올 때마다 대기를 처음부터 다시 시작했습니다: {waited:?}"
        );
    }
}
