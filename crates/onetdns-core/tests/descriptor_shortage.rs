//! What needs a low descriptor limit, or every descriptor taken: apart from the other tests, and
//! one at a time.
#![cfg(unix)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use onetdns_core::admission::{ConnectionLimiter, Socket};
use onetdns_core::listen::ACCEPT_RETRY;
use onetdns_core::poll::{AsSocket, Interest, PacedPoll};
use onetdns_core::test_sockets::{alone, every_upstream_place};
use onetdns_core::udp::descriptor_limit;
use onetdns_core::upstream;

#[test]
fn a_wait_the_os_refuses_pauses_and_every_socket_is_tried() {
    let _alone = alone();
    let socket = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let watched = (&socket as &dyn AsSocket, Interest::Read);
    // poll refuses more sockets than the process may open.
    let too_many = std::iter::repeat_n(watched, descriptor_limit() + 1);
    let mut poll = PacedPoll::default();
    let started = Instant::now();
    assert!(poll.wait(too_many, Duration::from_secs(30)).is_err());
    assert!((ACCEPT_RETRY..Duration::from_secs(5)).contains(&started.elapsed()));
    assert!(poll.ready(0));
}

#[test]
fn connections_and_upstream_sockets_leave_descriptors_for_the_rest() {
    let _alone = alone();
    let clients = ConnectionLimiter::of_process();
    let connect = || clients.try_acquire(Socket::Own).ok();
    let connections: Vec<_> = std::iter::from_fn(connect).collect();
    assert_eq!(connections.len(), descriptor_limit() / 2);
    let sockets = every_upstream_place();
    assert_eq!(sockets.len(), descriptor_limit() / 4);

    drop(connections);
    let connections = std::iter::from_fn(connect).collect::<Vec<_>>();
    assert_eq!(connections.len(), (descriptor_limit() - sockets.len()) / 2);
}

#[test]
fn a_host_out_of_descriptors_fails_an_upstream_socket_as_quota_exceeded() {
    let _alone = alone();
    let mut held = Vec::new();
    loop {
        match std::fs::File::open("/dev/null") {
            Ok(file) => held.push(file),
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(libc::EMFILE), "{error}");
                break;
            }
        }
    }

    let source: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    let error = upstream::udp(source).expect_err("서술자가 없는데 소켓을 열었습니다");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::QuotaExceeded,
        "서술자가 없어 묻지 못한 것을 다른 실패로 알렸습니다: {error}"
    );

    drop(held);
    let opened: Vec<_> = (0..upstream::limit())
        .map(|_| upstream::udp(source))
        .collect::<Result<_, _>>()
        .expect("열지 못한 소켓이 자리를 돌려주지 않았습니다");
    assert_eq!(opened.len(), upstream::limit());
}
