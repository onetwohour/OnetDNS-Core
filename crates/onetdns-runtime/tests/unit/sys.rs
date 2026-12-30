use super::*;

#[test]
fn worker_count_logic() {
    assert_eq!(worker_count(4), 4);
    assert_eq!(worker_count(1024), 1024, "설정한 수는 그대로 써야 합니다");
    assert_eq!(
        worker_count(0),
        std::thread::available_parallelism().map_or(1, |n| n.get())
    );
}

#[test]
fn poll_interval_is_bounded_for_public_runtime_callers() {
    let kept = Duration::from_millis(100);
    assert_eq!(poll_interval(Duration::ZERO), Duration::from_millis(1));
    assert_eq!(poll_interval(kept), kept);
    assert_eq!(
        poll_interval(Duration::from_secs(60)),
        Duration::from_secs(1)
    );
}

#[test]
fn udp_sockets_are_grouped_so_workers_can_share_one_client() {
    let cpus = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1);
    assert_eq!(udp_socket_groups(0), 1);
    assert_eq!(udp_socket_groups(1), 1);
    assert_eq!(udp_socket_groups(cpus), cpus);
    assert_eq!(udp_socket_groups(cpus * 4), cpus);
}

#[test]
fn fan_out_gives_every_worker_a_socket_round_robin() {
    let groups: Vec<UdpSocket> = (0..2)
        .map(|_| onetdns_core::udp::bind(([127, 0, 0, 1], 0)).expect("bind"))
        .collect();
    let ports: Vec<u16> = groups
        .iter()
        .map(|s| s.local_addr().expect("addr").port())
        .collect();
    let socks = fan_out_udp(&groups, 5).expect("fan out");
    assert_eq!(socks.len(), 5);
    for (idx, sock) in socks.iter().enumerate() {
        assert_eq!(
            sock.local_addr().expect("addr").port(),
            ports[idx % ports.len()],
            "워커 {idx}가 라운드로빈 순서를 벗어났습니다"
        );
    }
}

#[test]
fn a_port_left_to_the_system_is_a_single_one() {
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let (udp, tcp) = (bind_udp(any, 4).unwrap(), bind_tcp(any, 4).unwrap());
    assert_eq!((udp.len(), tcp.len()), (1, 1));
}

#[cfg(target_os = "linux")]
#[test]
fn listening_sockets_close_on_exec() {
    use std::os::unix::io::AsRawFd;

    const O_CLOEXEC: u32 = 0o2_000_000;
    let flags = |fd: i32| {
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).expect("fdinfo");
        let value = info
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .expect("flags 줄");
        u32::from_str_radix(value.trim(), 8).expect("8진수 플래그")
    };
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0))
        .and_then(|socket| socket.local_addr())
        .expect("빈 UDP 포트");
    let sockets = bind_udp(udp, 2).expect("UDP 수신 소켓");
    assert_eq!(sockets.len(), udp_socket_groups(2));
    for socket in sockets {
        assert_ne!(flags(socket.as_raw_fd()) & O_CLOEXEC, 0, "UDP 수신 소켓");
    }
    let tcp = TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("빈 TCP 포트");
    let listeners = bind_tcp(tcp, 2).expect("TCP 수신 소켓");
    assert_eq!(listeners.len(), 2);
    for listener in listeners {
        assert_ne!(flags(listener.as_raw_fd()) & O_CLOEXEC, 0, "TCP 수신 소켓");
    }
}

#[test]
/// A thread pinned outside the set never runs at all.
fn worker_affinity_uses_only_the_inherited_cpu_set() {
    let allowed = [0b1010u64, 0b10];
    assert_eq!(allowed_cpu(&allowed, 0), Some(1));
    assert_eq!(allowed_cpu(&allowed, 1), Some(3));
    assert_eq!(allowed_cpu(&allowed, 2), Some(65));
    assert_eq!(allowed_cpu(&allowed, 3), Some(1));
    assert_eq!(allowed_cpu(&[0], 0), None);
}

#[cfg(windows)]
#[test]
/// A silently failing call is the same as no optimisation.
fn windows_worker_ideal_processor_is_actually_applied() {
    let previous = windows::pin_to_core(0);
    assert_ne!(
        previous,
        windows::NO_IDEAL_PROCESSOR,
        "선호 코어 지정이 실패했습니다"
    );
    // The test harness may reuse this thread, so restore the original value.
    assert_ne!(
        windows::set_ideal_processor(previous),
        windows::NO_IDEAL_PROCESSOR,
        "원래 선호 코어로 되돌리지 못했습니다"
    );
}
