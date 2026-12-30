use super::*;
use crate::poll::{ring, Bell};
use std::collections::HashSet;
use std::net::UdpSocket;
use std::sync::mpsc;
use std::time::Instant;

const SOON: Duration = Duration::from_secs(5);

fn socket() -> UdpSocket {
    crate::udp::bind(([127, 0, 0, 1], 0)).unwrap()
}

fn wake(socket: &UdpSocket) {
    self::socket()
        .send_to(b"x", socket.local_addr().unwrap())
        .unwrap();
}

fn waited(poller: &Poller, timeout: Duration) -> Vec<Ready> {
    let mut ready = Vec::new();
    poller.wait(&mut ready, Some(timeout)).unwrap();
    ready
}

#[test]
fn ready_sockets_past_one_wait_get_their_turn_in_the_next() {
    let poller = Poller::new().unwrap();
    let sockets: Vec<_> = (0..EVENTS * 2 + 1).map(|_| socket()).collect();
    for (tag, socket) in (0..).zip(&sockets) {
        poller.add(socket, Interest::Read, tag).unwrap();
        wake(socket);
    }
    let seen: HashSet<u32> = (0..3)
        .flat_map(|_| waited(&poller, SOON))
        .map(|ready| ready.tag)
        .collect();
    assert_eq!(
        seen.len(),
        sockets.len(),
        "읽지 않은 소켓이 다른 소켓의 차례를 막았습니다"
    );
}

#[test]
fn a_bell_ends_a_wait_without_a_limit() {
    let bell = Bell::new().unwrap();
    let addr = bell.addr();
    let (done, waiting) = mpsc::channel();
    std::thread::spawn(move || {
        let poller = Poller::new().unwrap();
        poller.add(bell.socket(), Interest::Read, 0).unwrap();
        let mut ready = Vec::new();
        poller.wait(&mut ready, None).unwrap();
        let _ = done.send(ready.len());
    });
    std::thread::sleep(Duration::from_millis(50));
    ring(addr);
    assert_eq!(waiting.recv_timeout(SOON), Ok(1));
}

#[test]
fn a_signal_ends_a_wait_without_an_error() {
    let waiter = std::thread::spawn(|| {
        let started = Instant::now();
        assert_eq!(waited(&Poller::new().unwrap(), SOON), []);
        started.elapsed()
    });
    crate::test_sockets::interrupt(&waiter, SOON);
    assert!(waiter.join().unwrap() < SOON);
}
