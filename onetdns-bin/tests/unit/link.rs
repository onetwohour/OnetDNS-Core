use super::*;

use std::time::{Duration, Instant};

use super::testing::link;
use onetdns_core::test_time::WAIT;

#[test]
fn takes_only_the_matching_role_address_and_kind() {
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp.local_addr().unwrap();
    let tcp_addr = tcp.local_addr().unwrap();
    let mut pool = SocketPool::default();
    pool.put(SocketRole::Do53, udp_addr, ListeningSocket::Udp(udp));
    pool.put(SocketRole::Dot, tcp_addr, ListeningSocket::Tcp(tcp));

    assert!(pool.take_tcp(SocketRole::Do53, udp_addr).is_empty());
    assert!(pool.take_udp(SocketRole::Doq, udp_addr).is_empty());
    assert_eq!(pool.take_udp(SocketRole::Do53, udp_addr).len(), 1);
    assert!(pool.take_udp(SocketRole::Do53, udp_addr).is_empty());
    assert!(!pool.is_empty());
    assert_eq!(pool.take_tcp(SocketRole::Dot, tcp_addr).len(), 1);
    assert!(pool.is_empty());
}

#[test]
fn an_offer_stands_until_it_is_taken() {
    let links = Links::default();
    assert!(!links.offered().is_raised());
    links.offer(link().0);
    assert!(links.offered().is_raised());
    assert!(links.take_successor().is_some());
    assert!(!links.offered().is_raised());
}

#[test]
fn a_wait_ends_with_the_message_the_deadline_the_abort_or_the_other_side_leaving() {
    let (successor, predecessor) = link();
    successor
        .send(FromPredecessor::Released(Carried::default()))
        .unwrap();
    assert!(matches!(
        predecessor.recv(Instant::now() + WAIT, &[]),
        Ok(FromPredecessor::Released(_))
    ));

    assert_eq!(
        successor
            .recv(Instant::now() + Duration::from_millis(50), &[])
            .unwrap_err(),
        LinkError::TimedOut
    );
    let stop = Signal::default();
    let aborted = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            stop.raise();
        });
        successor.recv(Instant::now() + WAIT, &[&stop]).unwrap_err()
    });
    assert_eq!(aborted, LinkError::Aborted);

    drop(predecessor);
    assert_eq!(
        successor.recv(Instant::now() + WAIT, &[]).unwrap_err(),
        LinkError::Gone
    );
    assert_eq!(
        successor
            .send(FromPredecessor::Released(Carried::default()))
            .unwrap_err(),
        LinkError::Gone
    );
}
