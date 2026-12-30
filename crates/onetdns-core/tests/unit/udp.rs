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
