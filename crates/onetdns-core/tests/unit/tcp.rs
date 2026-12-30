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
    let mut stream =
        DeadlineTcp::new(server, Instant::now() + wait).stop_on(Arc::new(AtomicBool::new(false)));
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
