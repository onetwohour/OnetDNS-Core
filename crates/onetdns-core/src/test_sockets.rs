use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::LazyLock;

#[cfg(unix)]
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use onetdns_proto::{Message, RData, Record};

use crate::poll::{readable, Poller, Ready, Waker};
use crate::upstream;

/// Outlasts a password check in a debug build on a busy machine.
const DEADLINE: Duration = Duration::from_secs(60);

pub fn deadline_connect(addr: impl ToSocketAddrs) -> TcpStream {
    arm(TcpStream::connect(addr).expect("connecting to the test peer"))
}

pub fn deadline_accept(listener: &TcpListener) -> TcpStream {
    let waiting = readable(listener, DEADLINE).expect("waiting for the test peer");
    assert!(waiting, "the test peer did not connect");
    arm(listener.accept().expect("accepting the test peer").0)
}

pub fn woken(waker: &Waker, within: Duration) -> bool {
    let woken = readable(waker, within).expect("waiting on the waker");
    waker.clear();
    woken
}

pub fn ready_within(poller: &Poller, within: Duration) -> Vec<Ready> {
    let (mut ready, until) = (Vec::new(), Instant::now() + within);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let waited = poller.wait(&mut ready, Some(left));
        waited.expect("waiting on the poller");
        if !ready.is_empty() || left.is_zero() {
            return ready;
        }
    }
}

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

/// A query sent again gets the answer it had, so `respond` sees each query once.
pub fn udp_server<A: Into<Option<Message>>>(
    at: impl Into<SocketAddr>,
    respond: impl Fn(&Message) -> A + Send + 'static,
) -> SocketAddr {
    let socket = crate::udp::bind(at).expect("binding the test server");
    let addr = socket.local_addr().expect("the test server's address");
    std::thread::spawn(move || {
        let mut answers = HashMap::new();
        let mut buf = [0u8; 4096];
        while let Ok((len, from)) = socket.recv_from(&mut buf) {
            let Ok(query) = Message::parse(&buf[..len]) else {
                continue;
            };
            let answer = answers
                .entry((from, buf[..len].to_vec()))
                .or_insert_with(|| {
                    let answer = respond(&query).into();
                    answer.map(|answer| answer.try_encode().expect("encoding an answer"))
                });
            if let Some(answer) = answer {
                let _ = socket.send_to(answer, from);
            }
        }
    });
    addr
}

/// Below the ranges systems assign ports from.
pub fn tcp_udp_pair() -> (TcpListener, UdpSocket, SocketAddr) {
    tcp_udp_pair_on(Ipv4Addr::LOCALHOST.into())
}

pub fn tcp_udp_pair_on(ip: IpAddr) -> (TcpListener, UdpSocket, SocketAddr) {
    // Odd, to try each of the 16,384 ports before one again; large, to skip reserved blocks.
    const STRIDE: u16 = 10_125;
    static NEXT: LazyLock<AtomicU16> =
        LazyLock::new(|| AtomicU16::new(u16::from_ne_bytes(crate::random_array())));

    for _ in 0..0x4000 {
        let port = 0x4000 | (NEXT.fetch_add(STRIDE, Ordering::Relaxed) & 0x3FFF);
        let addr = SocketAddr::new(ip, port);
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

pub fn free_addr() -> SocketAddr {
    tcp_udp_pair().2
}

/// One end of a connection, so nothing else can listen on its port.
pub struct RefusingPort {
    pub addr: SocketAddr,
    _connection: [TcpStream; 2],
}

pub fn refusing_port() -> RefusingPort {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let end = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    RefusingPort {
        addr: end.local_addr().unwrap(),
        _connection: [end, listener.accept().unwrap().0],
    }
}

#[cfg(any(windows, target_os = "linux"))]
pub fn silent_port() -> (SocketAddr, impl Sized) {
    #[cfg(windows)]
    {
        let port = refusing_port();
        (port.addr, port)
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: a live socket and no pointers.
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let addr = listener.local_addr().unwrap();
        (addr, (TcpStream::connect(addr).unwrap(), listener))
    }
}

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

#[cfg(unix)]
pub fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    let alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    lower_descriptor_limit();
    alone
}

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

#[cfg(unix)]
pub fn interrupt<T>(waiter: &std::thread::JoinHandle<T>, limit: Duration) {
    use std::os::unix::thread::JoinHandleExt;

    extern "C" fn ignore(_: libc::c_int) {}
    // SAFETY: an empty handler. Without SA_RESTART the waiting call fails with EINTR.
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

pub fn answer_for(request: &Message, rdata: RData) -> Message {
    let mut reply = Message::default();
    reply.header.id = request.header.id;
    reply.header.response = true;
    reply.header.recursion_available = true;
    reply.question = request.question.clone();
    let name = request.asked().name.clone();
    reply.answers.push(Record::new(name, 60, rdata));
    reply
}

pub fn upstream_answering(answer: Ipv4Addr) -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), move |request| {
        answer_for(request, RData::A(answer))
    })
}

/// An upstream that answers each query only once told to.
pub fn held_upstream(answer: Ipv4Addr) -> (SocketAddr, Receiver<()>, Sender<()>) {
    let (asked, waiting) = channel();
    let (release, released) = channel::<()>();
    let upstream = udp_server(([127, 0, 0, 1], 0), move |request| {
        asked.send(()).ok()?;
        released.recv_timeout(crate::test_time::WAIT).ok()?;
        Some(answer_for(request, RData::A(answer)))
    });
    (upstream, waiting, release)
}

pub fn query(id: u16, name: &str) -> Vec<u8> {
    let name = onetdns_proto::Name::from_str(name).unwrap();
    let query = Message::query(id, name, onetdns_proto::RecordType::A);
    query.try_encode().unwrap()
}
