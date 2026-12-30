use super::*;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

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
fn a_prepared_listener_hands_out_connections_that_neither_block_nor_delay() {
    let limit = Duration::from_secs(10);
    for addr in ["127.0.0.1:0", "[::1]:0"] {
        let Ok(listener) = tcp(addr.parse().unwrap()) else {
            continue;
        };
        prepare(&listener).unwrap();
        let addr = listener.local_addr().unwrap();
        let (returned, waiting) = mpsc::channel::<()>();
        // Ends an accept that waits.
        let late = thread::spawn(move || {
            let waits = waiting.recv_timeout(limit) == Err(RecvTimeoutError::Timeout);
            waits.then(|| TcpStream::connect(addr))
        });
        let none = accept(&listener);
        drop(returned);
        late.join().unwrap();
        assert_eq!(none.unwrap_err().kind(), io::ErrorKind::WouldBlock);

        let client = TcpStream::connect(addr).unwrap();
        assert!(crate::poll::readable(&listener, limit).unwrap());
        let (mut accepted, peer) = accept(&listener).unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        assert!(accepted.nodelay().unwrap(), "작은 쓰기를 붙잡아 둡니다");
        accepted.set_read_timeout(Some(limit)).unwrap();
        let started = Instant::now();
        let error = accepted.read(&mut [0; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(started.elapsed() < limit, "읽기가 기다렸습니다");
    }
}

#[cfg(unix)]
#[test]
fn an_accepted_connection_is_not_inherited_by_children() {
    use std::os::fd::AsRawFd;

    let listener = tcp("127.0.0.1:0".parse().unwrap()).unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (accepted, _) = accept(&listener).unwrap();
    // SAFETY: a live socket.
    let flags = unsafe { libc::fcntl(accepted.as_raw_fd(), libc::F_GETFD) };
    assert_eq!(flags, libc::FD_CLOEXEC);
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
