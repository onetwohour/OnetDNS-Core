use super::*;
use std::time::Duration;

use crate::poll::Ready;

/// Where a socket can change its port.
const KEEPS_SPARES: bool = cfg!(any(target_os = "linux", target_os = "android"));

const SOON: Duration = Duration::from_secs(5);

fn loopback() -> SocketAddr {
    ([127, 0, 0, 1], 0).into()
}

fn asks(server: &UdpSocket, udp: &Udp) -> SocketAddr {
    udp.send_to(b"q", server.local_addr().unwrap()).unwrap();
    server.recv_from(&mut [0; 8]).unwrap().1
}

fn waited(poller: &Poller, timeout: Duration) -> Vec<Ready> {
    let mut ready = Vec::new();
    poller.wait(&mut ready, Some(timeout)).unwrap();
    ready
}

/// The server's answer, once it has arrived.
fn answered(server: &UdpSocket, udp: &Udp, poller: &Poller, tag: u32) {
    server.send_to(b"a", asks(server, udp)).unwrap();
    let socket = handle(&**udp);
    assert_eq!(waited(poller, SOON), [Ready { socket, tag }]);
}

fn spares(sockets: &UdpSockets<'_>) -> [usize; 2] {
    sockets.spares.each_ref().map(VecDeque::len)
}

#[test]
fn each_exchange_leaves_from_a_port_of_its_own() {
    let server = crate::udp::bind(loopback()).unwrap();
    let poller = Poller::new().unwrap();
    let mut sockets = UdpSockets::new(&poller);
    for source in [loopback(), ([0, 0, 0, 0], 0).into()] {
        let ports = [(); 4].map(|()| {
            let udp = sockets.open(source, 0).unwrap();
            assert_eq!(spares(&sockets), [0, 0]);
            let from = asks(&server, &udp);
            sockets.close(udp);
            assert_eq!(spares(&sockets), [usize::from(KEEPS_SPARES), 0]);
            crate::udp::bind(from).expect("교환이 끝난 소켓이 포트를 쥐고 있습니다");
            from.port()
        });
        assert!(
            ports.iter().any(|port| *port != ports[0]),
            "교환 넷이 같은 포트로 나갔습니다"
        );
    }
}

#[test]
fn an_exchange_does_not_read_what_came_for_the_one_before() {
    let server = crate::udp::bind(loopback()).unwrap();
    let poller = Poller::new().unwrap();
    let mut sockets = UdpSockets::new(&poller);
    let udp = sockets.open(loopback(), 1).unwrap();
    answered(&server, &udp, &poller, 1);
    sockets.close(udp);
    let next = sockets.open(loopback(), 1).unwrap();
    let read = next.recv(&mut [0; 8]).unwrap_err();
    assert_eq!(read.kind(), ErrorKind::WouldBlock);
}

#[test]
fn a_spare_with_something_to_read_wakes_one_wait() {
    let server = crate::udp::bind(loopback()).unwrap();
    let poller = Poller::new().unwrap();
    let mut sockets = UdpSockets::new(&poller);
    let [quiet, late] = [1, 2].map(|tag| sockets.open(loopback(), tag).unwrap());
    answered(&server, &late, &poller, 2);
    let kept = handle(&*quiet);
    sockets.close(late);
    sockets.close(quiet);
    for event in waited(&poller, Duration::ZERO) {
        sockets.close_spare(event.socket);
    }
    assert_eq!(waited(&poller, Duration::ZERO), []);
    let left = sockets.spares[0].iter().map(|udp| handle(&**udp));
    let expected = KEEPS_SPARES.then_some(kept);
    assert_eq!(left.collect::<Vec<_>>(), Vec::from_iter(expected));
}

#[test]
fn a_spare_is_watched_with_the_tag_of_its_next_owner() {
    let server = crate::udp::bind(loopback()).unwrap();
    let poller = Poller::new().unwrap();
    let mut sockets = UdpSockets::new(&poller);
    for tag in [3, 4, 4] {
        let udp = sockets.open(loopback(), tag).unwrap();
        answered(&server, &udp, &poller, tag);
        udp.recv(&mut [0; 8]).unwrap();
        sockets.close(udp);
    }
}

#[test]
fn a_spare_serves_only_the_source_it_leaves_from() {
    let server = crate::udp::bind(loopback()).unwrap();
    let poller = Poller::new().unwrap();
    let mut sockets = UdpSockets::new(&poller);
    let udp = sockets.open(([0, 0, 0, 0], 0).into(), 0).unwrap();
    asks(&server, &udp);
    sockets.close(udp);
    let udp = sockets.open(loopback(), 0).unwrap();
    assert_eq!(udp.local_addr().unwrap().ip(), loopback().ip());
}

#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn spares_go_with_the_load() {
    let poller = Poller::new().unwrap();
    let left = |kept: usize, in_use| {
        let mut sockets = UdpSockets::new(&poller);
        let open: Vec<_> = (0..kept)
            .map(|_| sockets.open(loopback(), 0).unwrap())
            .collect();
        open.into_iter().for_each(|udp| sockets.close(udp));
        sockets.fit(in_use);
        spares(&sockets)[0]
    };
    assert_eq!(left(12, 4), 12);
    assert_eq!(left(13, 4), 4);
    assert_eq!(left(8, 0), 8);
    assert_eq!(left(9, 0), 4);
}

#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn the_oldest_spare_of_the_family_with_more_goes_first() {
    let poller = Poller::new().unwrap();
    let mut sockets = UdpSockets::new(&poller);
    let v6 = (std::net::Ipv6Addr::UNSPECIFIED, 0).into();
    let open =
        [loopback(), loopback(), loopback(), v6].map(|source| sockets.open(source, 0).unwrap());
    let newest = handle(&*open[2]);
    open.into_iter().for_each(|udp| sockets.close(udp));
    sockets.keep(2);
    assert_eq!(spares(&sockets), [1, 1]);
    assert_eq!(handle(&*sockets.spares[0][0]), newest);
}
