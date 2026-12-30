use super::*;
use crate::poll::{ring, Bell};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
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
    let mut ready = vec![Ready { fd: -1, tag: 0 }];
    poller.wait(&mut ready, Some(timeout)).unwrap();
    ready
}

#[test]
fn a_wait_reports_the_ready_sockets_until_they_are_read() {
    let poller = Poller::new().unwrap();
    let sockets: Vec<_> = (0..3).map(|_| socket()).collect();
    for (tag, socket) in (0..).zip(&sockets) {
        poller.add(socket, Interest::Read, tag).unwrap();
    }
    let started = Instant::now();
    assert_eq!(waited(&poller, Duration::from_millis(30)), []);
    assert!(started.elapsed() >= Duration::from_millis(25));

    wake(&sockets[1]);
    let ready = Ready {
        fd: sockets[1].as_raw_fd(),
        tag: 1,
    };
    for _ in 0..2 {
        assert_eq!(waited(&poller, SOON), [ready]);
    }
    sockets[1].recv(&mut [0]).unwrap();
    assert_eq!(waited(&poller, Duration::ZERO), []);
}

#[test]
fn a_closed_socket_is_forgotten() {
    let poller = Poller::new().unwrap();
    let socket = socket();
    poller.add(&socket, Interest::Read, u32::MAX).unwrap();
    wake(&socket);
    assert_eq!(waited(&poller, SOON).len(), 1);
    drop(socket);
    assert_eq!(waited(&poller, Duration::ZERO), []);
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
fn a_watch_follows_its_socket_and_what_that_waits_for() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let connect = || {
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (stream, crate::test_sockets::deadline_accept(&listener))
    };
    let (mut stream, mut peer) = connect();
    let poller = Poller::new().unwrap();
    let mut watch = Watch::default();
    let tags = |ready: Vec<Ready>| ready.iter().map(|ready| ready.tag).collect::<Vec<_>>();

    for _ in 0..2 {
        watch
            .follow(&poller, &stream, Interest::Write, 7)
            .expect("이미 지켜보는 소켓을 다시 등록했습니다");
        assert_eq!(tags(waited(&poller, SOON)), [7]);
    }
    watch.follow(&poller, &stream, Interest::Read, 7).unwrap();
    assert_eq!(tags(waited(&poller, Duration::ZERO)), []);
    peer.write_all(b"x").unwrap();
    assert_eq!(tags(waited(&poller, SOON)), [7]);

    watch.end(&poller, &stream).unwrap();
    assert_eq!(tags(waited(&poller, Duration::ZERO)), []);
    watch.follow(&poller, &stream, Interest::Read, 8).unwrap();
    assert_eq!(tags(waited(&poller, SOON)), [8]);
    stream.read_exact(&mut [0]).unwrap();

    let replacement = connect();
    stream = replacement.0;
    peer = replacement.1;
    watch.follow(&poller, &stream, Interest::Read, 8).unwrap();
    peer.write_all(b"x").unwrap();
    assert_eq!(
        waited(&poller, SOON),
        [Ready {
            fd: stream.as_raw_fd(),
            tag: 8
        }],
        "바뀐 소켓을 등록하지 않았습니다"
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
