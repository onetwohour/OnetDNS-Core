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

/// A system that does not randomize counts up, past the ports other sockets take meanwhile.
fn assert_unpredictable(ports: &[u16]) {
    let near = ports
        .windows(2)
        .filter(|pair| (1..100).contains(&pair[1].wrapping_sub(pair[0])))
        .count();
    assert!(near < ports.len() / 2, "{ports:?}");
}

fn ports_given(ip: IpAddr) -> Vec<u16> {
    let sockets: Vec<UdpSocket> = (0..16).map(|_| bind((ip, 0)).expect("bind")).collect();
    let given = sockets.iter().map(|socket| {
        let local = socket.local_addr().unwrap();
        assert_eq!(local.ip(), ip);
        local.port()
    });
    given.collect()
}

#[test]
fn port_zero_gets_an_unpredictable_port() {
    assert_unpredictable(&ports_given(IpAddr::from([127, 0, 0, 1])));
}

#[test]
fn port_zero_gets_an_unpredictable_port_over_ipv6() {
    if bind((std::net::Ipv6Addr::LOCALHOST, 0)).is_err() {
        return;
    }
    assert_unpredictable(&ports_given("::1".parse().unwrap()));
}

#[cfg(windows)]
#[test]
fn a_port_that_stands_in_for_taken_ones_is_used_no_more_than_others() {
    const OPENED: usize = 300_000;
    let picks = windows::Picks::new();
    assert!(!picks.stands_in(50_000), "처음 나온 포트를 거절했습니다");
    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    // A hypervisor may reserve a block of ports at any time.
    for (block, tries_at_most) in [(0..0, 1.05), (50_000..52_000, 1.2)] {
        let mut open = || {
            for tries in 1.. {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let mut port = 0xC000 | (state >> 50) as u16;
                while block.contains(&port) || port % 100 == 7 {
                    port += 1;
                }
                if !picks.stands_in(port) {
                    return (port, tries);
                }
            }
            unreachable!()
        };
        // Until the ports seen before the block was taken are forgotten.
        for _ in 0..1 << 17 {
            open();
        }
        let mut used = std::collections::HashMap::new();
        let mut tries = 0;
        for _ in 0..OPENED {
            let (port, tried) = open();
            *used.entry(port).or_insert(0) += 1;
            tries += tried;
        }
        let mean = OPENED / used.len();
        let (port, most) = used.into_iter().max_by_key(|&(_, times)| times).unwrap();
        assert!(
            most < 3 * mean,
            "포트 {port} 을 {most}번 썼습니다. 평균은 {mean}번입니다"
        );
        let tries = f64::from(tries) / OPENED as f64;
        assert!(tries < tries_at_most, "한 번 여는 데 {tries}번 골랐습니다");
    }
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
    assert_unpredictable(&ports);
}

#[test]
fn a_fixed_port_is_kept() {
    let addr = crate::test_sockets::free_addr();
    let socket = bind(addr).expect("bind");
    assert_eq!(socket.local_addr().unwrap(), addr);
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
