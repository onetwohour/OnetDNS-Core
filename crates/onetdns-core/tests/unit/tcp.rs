use super::*;
use std::net::{Ipv4Addr, TcpListener};

use crate::test_time::{wait_until, WAIT};

const ANY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

fn assert_connects_without_waiting(listener: TcpListener) {
    let any: SocketAddr = match listener.local_addr().unwrap() {
        SocketAddr::V4(_) => ANY,
        SocketAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let mut stream = start_connect(listener.local_addr().unwrap(), any).unwrap();
    let connecting = (&stream as &dyn Pollable, Interest::Write);
    assert!(any_ready([connecting], WAIT).unwrap());
    assert!(connect_done(&stream).unwrap(), "연결이 끝나지 않았습니다");
    let read = stream.read(&mut [0u8; 1]);
    assert_eq!(read.unwrap_err().kind(), io::ErrorKind::WouldBlock);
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
    let connect = |source| {
        let connecting = start_connect(target, source).unwrap();
        DeadlineTcp::connecting(connecting, Instant::now() + WAIT).unwrap()
    };
    let stream = connect(source);
    let (_, peer) = listener.accept().unwrap();
    assert_eq!(peer.ip(), Ipv4Addr::new(127, 0, 0, 2));
    assert_eq!(
        stream.get_ref().local_addr().unwrap().ip(),
        Ipv4Addr::new(127, 0, 0, 2)
    );

    connect(ANY);
    let (_, peer) = listener.accept().unwrap();
    assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
}

#[test]
fn a_peer_is_waited_for_until_it_falls_silent() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let read_slowly = |limit: Duration| {
        let stream = DeadlineTcp::connect(listener.local_addr().unwrap(), None, None).unwrap();
        let mut stream = stream.silent_for(limit);
        let mut peer = crate::test_sockets::deadline_accept(&listener);
        let sender = std::thread::spawn(move || {
            for _ in 0..8 {
                std::thread::sleep(limit / 6);
                peer.write_all(b"x").unwrap();
            }
            peer
        });
        let started = Instant::now();
        let read = stream.read_exact(&mut [0u8; 8]);
        let peer = sender.join().unwrap();
        read.ok()?;
        assert!(started.elapsed() > limit);
        Some((stream, peer))
    };
    let (mut read, mut limit) = (None, Duration::from_millis(300));
    wait_until("바이트가 계속 오는데 끊었습니다", || {
        limit *= 2;
        read = read_slowly(limit);
        read.is_some()
    });
    let (mut stream, _peer) = read.unwrap();
    let silent = Instant::now();
    let error = stream.read(&mut [0u8; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(silent.elapsed() >= limit);

    let mut stream = stream.silent_for(2 * WAIT);
    let cut = Instant::now();
    stream.set_deadline(cut + limit / 6);
    let error = stream.read(&mut [0u8; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(cut.elapsed() < WAIT);
}

#[test]
fn a_stream_that_resets_on_close_resets_its_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    // Armed first: macOS lets no option be set on a socket its peer has reset.
    let mut server = crate::test_sockets::deadline_accept(&listener);
    reset_on_close(&client).unwrap();
    drop(client);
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
        let mut stream = DeadlineTcp::new(server, Instant::now() + wait).unwrap();
        stream.read(&mut [0; 1])
    });
    crate::test_sockets::interrupt(&reader, wait * 20);
    let error = reader.join().unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[cfg(any(windows, target_os = "linux"))]
#[test]
fn a_connect_under_way_is_not_done() {
    let (silent, _held) = crate::test_sockets::silent_port();
    let stream = start_connect(silent, ANY).unwrap();
    assert!(!connect_done(&stream).unwrap());
}

#[test]
fn connect_to_a_closed_port_fails_without_waiting_out_the_timeout() {
    let closed = crate::test_sockets::refusing_port();
    for source in [ANY, (Ipv4Addr::new(127, 0, 0, 2), 0).into()] {
        let started = Instant::now();
        // Windows retries a refused connect for about two seconds before giving up.
        let connected = start_connect(closed.addr, source)
            .and_then(|stream| DeadlineTcp::connecting(stream, started + 2 * WAIT));
        assert!(connected.is_err());
        assert!(
            started.elapsed() < WAIT,
            "거절된 연결을 시간 초과까지 기다렸습니다"
        );
    }
}

#[cfg(unix)]
#[test]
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

fn slow_drip_peer(pause: Duration) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        for byte in 0..=u8::MAX {
            if stream.write_all(&[byte]).is_err() {
                break;
            }
            std::thread::sleep(pause);
        }
    });
    (addr, peer)
}

#[test]
fn slow_drip_cannot_extend_the_deadline() {
    for stop in [None, Some(Arc::default())] {
        let mut limit = Duration::from_millis(250);
        wait_until("기한 전에 온 것을 읽어야 합니다", || {
            limit *= 2;
            let (addr, peer) = slow_drip_peer(limit / 16);
            let deadline = Instant::now() + limit;
            let mut stream = DeadlineTcp::connect(addr, deadline, stop.clone()).unwrap();
            let mut bytes = [0u8; 256];
            let error = stream.read_exact(&mut bytes).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            drop(stream);
            peer.join().unwrap();
            bytes[..2] == [0, 1]
        });
    }
}

#[cfg(unix)]
#[test]
/// Windows loopback takes the whole write at once.
fn a_slow_reader_cannot_stretch_a_write_past_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let reader = std::thread::spawn(move || {
        let mut chunk = vec![0u8; 256 * 1024];
        while matches!(peer.read(&mut chunk), Ok(1..)) {
            std::thread::sleep(Duration::from_millis(25));
        }
    });
    let deadline = Instant::now() + Duration::from_millis(500);
    let mut stream = DeadlineTcp::new(server, deadline).unwrap();
    let written = stream.write_all(&vec![0u8; 64 * 1024 * 1024]);
    drop(stream);
    reader.join().unwrap();
    assert!(
        matches!(&written, Err(error) if error.kind() == io::ErrorKind::TimedOut),
        "조금씩 읽는 상대가 쓰기를 기한 뒤로 늘림: {written:?}"
    );
}

#[test]
fn stop_ends_a_blocked_read_before_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let stop = Arc::new(Signal::default());
    let mut stream = DeadlineTcp::new(server, None)
        .unwrap()
        .stop_on(stop.clone());
    let reader = std::thread::spawn(move || {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap_err().kind()
    });
    std::thread::sleep(Duration::from_millis(20));
    stop.raise();
    assert_eq!(reader.join().unwrap(), io::ErrorKind::ConnectionAborted);
    drop(client);
}

#[test]
fn stop_ends_a_blocked_write_before_the_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let stop = Arc::new(Signal::default());
    let mut stream = DeadlineTcp::new(server, Instant::now() + WAIT)
        .unwrap()
        .stop_on(stop.clone());
    let writer = std::thread::spawn(move || {
        let chunk = vec![0u8; 1 << 20];
        loop {
            if let Err(error) = stream.write_all(&chunk) {
                return error.kind();
            }
        }
    });
    std::thread::sleep(Duration::from_millis(200));
    stop.raise();
    assert_eq!(writer.join().unwrap(), io::ErrorKind::ConnectionAborted);
    drop(client);
}

#[test]
fn a_stop_is_terminal_for_connects_reads_and_writes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(Signal::default());
    let mut stream = DeadlineTcp::connect(addr, None, Some(stop.clone())).unwrap();
    stop.raise();
    let connected = DeadlineTcp::connect(addr, None, Some(stop));
    for ended in [
        connected.err().unwrap(),
        stream.read(&mut [0]).unwrap_err(),
        stream.write(&[0]).unwrap_err(),
    ] {
        assert_eq!(ended.kind(), io::ErrorKind::ConnectionAborted);
    }
}

#[test]
fn a_moved_deadline_replaces_the_last() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut stream = DeadlineTcp::connect(listener.local_addr().unwrap(), None, None).unwrap();
    stream.set_deadline(Instant::now());
    assert_eq!(
        stream.write(&[1]).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    stream.set_deadline(Instant::now() + WAIT);
    assert_eq!(stream.write(&[1]).unwrap(), 1);
}

#[test]
fn connect_refuses_a_spent_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let error = DeadlineTcp::connect(listener.local_addr().unwrap(), Instant::now(), None)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
