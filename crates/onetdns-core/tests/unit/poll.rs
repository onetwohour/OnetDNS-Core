use super::*;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::{mpsc, Arc};
use std::time::Instant;

use crate::test_sockets::ready_within;
use crate::test_time::WAIT;

const QUIET: Duration = Duration::from_millis(100);

/// Windows ends a wait on a tick of its clock, which may come before the time is up.
fn assert_waited(started: Instant) {
    assert!(started.elapsed() >= QUIET / 2);
}

#[test]
fn waits_for_a_datagram_and_times_out_without_one() {
    let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let started = Instant::now();
    assert!(!readable(&socket, QUIET).unwrap());
    assert_waited(started);

    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    sender.send_to(b"x", socket.local_addr().unwrap()).unwrap();
    assert!(readable(&socket, WAIT).unwrap());
}

#[test]
fn any_ready_wakes_for_any_watched_socket() {
    let quiet = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let busy = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let reading = |sockets: &[&UdpSocket], timeout| {
        any_ready(
            sockets
                .iter()
                .map(|socket| (*socket as &dyn Pollable, Interest::Read)),
            timeout,
        )
    };
    let started = Instant::now();
    assert!(!reading(&[&quiet, &busy], QUIET).unwrap());
    assert_waited(started);

    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    sender.send_to(b"x", busy.local_addr().unwrap()).unwrap();
    assert!(reading(&[&quiet, &busy], WAIT).unwrap());

    assert!(
        reading(&[&quiet; MAX_WATCHED + 1], Duration::ZERO).is_err(),
        "감시 상한을 넘는 소켓 목록을 받았습니다"
    );
}

#[test]
fn any_ready_wakes_for_a_waker_beside_a_socket() {
    let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let waker = Waker::new().unwrap();
    let ready = |timeout| {
        let socket = (&socket as &dyn Pollable, Interest::Read);
        any_ready([socket, (&waker, Interest::Read)], timeout).unwrap()
    };
    let started = Instant::now();
    assert!(!ready(QUIET));
    assert_waited(started);
    waker.wake();
    assert!(ready(WAIT));
    waker.clear();
    assert!(!ready(Duration::ZERO));
    socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
    assert!(ready(WAIT));
}

#[test]
fn a_write_interest_wakes_for_room_to_write_and_a_read_one_does_not() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _accepted = listener.accept().unwrap();
    assert!(any_ready([(&stream as &dyn Pollable, Interest::Write)], WAIT).unwrap());
    let started = Instant::now();
    assert!(!any_ready([(&stream as &dyn Pollable, Interest::Read)], QUIET).unwrap());
    assert_waited(started);
}

/// On Linux a child another test is starting may hold a closed socket for a moment.
fn assert_settles_on(poller: &Poller, mut expected: Vec<u32>) {
    expected.sort_unstable();
    let started = Instant::now();
    loop {
        let ready = ready_within(poller, Duration::from_millis(30));
        let mut tags: Vec<u32> = ready.iter().map(|ready| ready.tag).collect();
        tags.sort_unstable();
        if tags == expected {
            return;
        }
        assert!(started.elapsed() < WAIT, "{tags:?} != {expected:?}");
    }
}

#[test]
fn a_poller_reports_the_ready_sockets_until_they_are_read() {
    let poller = Poller::new().unwrap();
    let sockets: Vec<_> = (0..3)
        .map(|_| crate::udp::bind(([127, 0, 0, 1], 0)).unwrap())
        .collect();
    let mut watches: Vec<_> = sockets.iter().map(|_| Watch::default()).collect();
    for (tag, (watch, socket)) in (0..).zip(watches.iter_mut().zip(&sockets)) {
        watch.follow(&poller, socket, Interest::Read, tag).unwrap();
    }
    let started = Instant::now();
    assert_eq!(ready_within(&poller, QUIET), []);
    assert_waited(started);

    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    sender
        .send_to(b"x", sockets[1].local_addr().unwrap())
        .unwrap();
    let ready = Ready {
        socket: handle(&sockets[1]),
        tag: 1,
    };
    let started = Instant::now();
    for _ in 0..2 {
        assert_eq!(ready_within(&poller, WAIT), [ready]);
    }
    assert!(started.elapsed() < WAIT, "준비된 소켓을 두고 기다렸습니다");
    sockets[1].recv(&mut [0]).unwrap();
    assert_eq!(ready_within(&poller, Duration::ZERO), []);
}

#[test]
fn ready_sockets_past_one_wait_get_their_turn_in_the_next() {
    let poller = Poller::new().unwrap();
    let watched: Vec<_> = (0..EVENTS as u32 * 2 + 1)
        .map(|tag| {
            let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
            let mut watch = Watch::default();
            watch.follow(&poller, &socket, Interest::Read, tag).unwrap();
            socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
            assert!(readable(&socket, WAIT).unwrap());
            (socket, watch)
        })
        .collect();
    let waits = [(); 3].map(|()| ready_within(&poller, WAIT));
    let most = waits.iter().map(Vec::len).max().unwrap();
    assert!(most < watched.len(), "한 번에 {most}개를 돌려줬습니다");
    let seen: HashSet<u32> = waits.iter().flatten().map(|ready| ready.tag).collect();
    assert_eq!(
        seen.len(),
        watched.len(),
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
        assert_eq!(tags(ready_within(&poller, WAIT)), [7]);
    }
    watch.follow(&poller, &stream, Interest::Read, 7).unwrap();
    assert_eq!(tags(ready_within(&poller, Duration::ZERO)), []);
    peer.write_all(b"x").unwrap();
    assert_eq!(tags(ready_within(&poller, WAIT)), [7]);
    watch.follow(&poller, &stream, Interest::Read, 9).unwrap();
    assert_eq!(tags(ready_within(&poller, WAIT)), [9]);

    watch.end(&poller, &stream).unwrap();
    assert_eq!(tags(ready_within(&poller, Duration::ZERO)), []);
    watch.follow(&poller, &stream, Interest::Read, 8).unwrap();
    assert_eq!(tags(ready_within(&poller, WAIT)), [8]);
    stream.read_exact(&mut [0]).unwrap();

    let replacement = connect();
    stream = replacement.0;
    peer = replacement.1;
    watch.follow(&poller, &stream, Interest::Read, 8).unwrap();
    peer.write_all(b"x").unwrap();
    assert_eq!(
        ready_within(&poller, WAIT),
        [Ready {
            socket: handle(&stream),
            tag: 8
        }],
        "바뀐 소켓을 등록하지 않았습니다"
    );
    watch.end(&poller, &stream).unwrap();
    assert_eq!(tags(ready_within(&poller, Duration::ZERO)), []);
}

#[test]
fn a_watch_that_waited_to_read_can_wait_to_write() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _peer = crate::test_sockets::deadline_accept(&listener);
    let poller = Poller::new().unwrap();
    let mut watch = Watch::default();
    for _ in 0..3 {
        watch.follow(&poller, &stream, Interest::Read, 1).unwrap();
        assert_settles_on(&poller, Vec::new());
        watch.follow(&poller, &stream, Interest::Write, 2).unwrap();
        assert_settles_on(&poller, vec![2]);
    }
    watch.follow(&poller, &stream, Interest::Read, 1).unwrap();
    assert_settles_on(&poller, Vec::new());
    watch.end(&poller, &stream).unwrap();
    (&_peer).write_all(b"x").unwrap();
    assert!(readable(&stream, WAIT).unwrap());
    assert_settles_on(&poller, Vec::new());
}

#[test]
fn a_poller_may_go_before_the_sockets_it_watched() {
    let sockets: Vec<_> = (0..100)
        .map(|_| crate::udp::bind(([127, 0, 0, 1], 0)).unwrap())
        .collect();
    let poller = Poller::new().unwrap();
    let mut watches: Vec<_> = sockets.iter().map(|_| Watch::default()).collect();
    for (watch, socket) in watches.iter_mut().zip(&sockets) {
        watch.follow(&poller, socket, Interest::Read, 0).unwrap();
    }
    assert_eq!(ready_within(&poller, Duration::ZERO), []);
    drop((poller, watches));
    for socket in &sockets {
        socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        assert!(readable(socket, WAIT).unwrap());
    }
}

#[test]
fn a_closed_socket_ends_no_wait() {
    let poller = Poller::new().unwrap();
    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let readable = |tag| {
        let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let mut watch = Watch::default();
        watch.follow(&poller, &socket, Interest::Read, tag).unwrap();
        sender.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        (socket, watch)
    };
    let closed = readable(3);
    assert_eq!(ready_within(&poller, WAIT).len(), 1);
    let (open, watch) = readable(4);
    drop(closed);
    assert_settles_on(&poller, vec![4]);
    drop((open, watch));
    assert_settles_on(&poller, Vec::new());

    let quiet = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut watch = Watch::default();
    watch.follow(&poller, &quiet, Interest::Read, 5).unwrap();
    assert_settles_on(&poller, Vec::new());
    drop(quiet);
    assert_settles_on(&poller, Vec::new());
}

#[test]
fn a_watch_that_outlives_its_socket_lets_go_of_no_other() {
    let poller = Poller::new().unwrap();
    let open = || crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut reused = 0;
    for tag in 0..64 {
        let mut watch = Watch::default();
        let socket = {
            let mut outliving = Watch::default();
            let closed = open();
            outliving
                .follow(&poller, &closed, Interest::Read, 100)
                .unwrap();
            let number = handle(&closed);
            drop(closed);
            let socket = open();
            watch.follow(&poller, &socket, Interest::Read, tag).unwrap();
            reused += u32::from(handle(&socket) == number);
            socket
        };
        socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        let tags = ready_within(&poller, WAIT)
            .into_iter()
            .map(|ready| ready.tag);
        assert_eq!(tags.collect::<Vec<_>>(), [tag]);
    }
    assert!(
        reused > 0,
        "닫은 소켓의 번호가 한 번도 다시 쓰이지 않았습니다"
    );
}

#[test]
fn watches_dropped_in_any_order_leave_the_others_as_they_are() {
    let poller = Poller::new().unwrap();
    let mut kept: Vec<(u32, UdpSocket, Watch)> = Vec::new();
    for tag in 0..100 {
        let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let mut watch = Watch::default();
        watch.follow(&poller, &socket, Interest::Read, tag).unwrap();
        socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        assert!(readable(&socket, WAIT).unwrap());
        kept.push((tag, socket, watch));
        let at = tag as usize * 7 % kept.len();
        if tag % 2 == 1 {
            kept.swap_remove(at);
        } else {
            let (tag, socket, watch) = &mut kept[at];
            *tag += 1000;
            watch.follow(&poller, socket, Interest::Read, *tag).unwrap();
        }
        assert_settles_on(&poller, kept.iter().map(|(tag, ..)| *tag).collect());
    }
}

#[test]
fn a_connection_the_peer_ended_ends_a_wait() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    for resets in [false, true] {
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let peer = crate::test_sockets::deadline_accept(&listener);
        let poller = Poller::new().unwrap();
        let mut watch = Watch::default();
        watch.follow(&poller, &stream, Interest::Read, 5).unwrap();
        assert_eq!(ready_within(&poller, Duration::ZERO), []);
        if resets {
            crate::tcp::reset_on_close(&peer).unwrap();
        }
        drop(peer);
        assert_eq!(ready_within(&poller, WAIT).len(), 1, "RST: {resets}");
    }
}

#[test]
fn a_waker_ends_waits_until_it_is_cleared() {
    let waker = Waker::new().unwrap();
    let poller = Poller::new().unwrap();
    let mut watch = Watch::default();
    watch.follow(&poller, &waker, Interest::Read, 6).unwrap();
    assert_eq!(ready_within(&poller, Duration::ZERO), []);
    std::thread::scope(|scope| {
        scope.spawn(|| waker.wake());
        assert_eq!(ready_within(&poller, WAIT).len(), 1);
    });
    for _ in 0..1000 {
        waker.wake();
    }
    assert_eq!(ready_within(&poller, WAIT).len(), 1);
    waker.clear();
    assert_eq!(ready_within(&poller, Duration::ZERO), []);
}

#[test]
fn a_waker_ends_a_wait_without_a_limit() {
    let any = |waker: &Waker| readable(waker, Duration::MAX).unwrap();
    let poller = |waker: &Waker| {
        let (poller, mut watch) = (Poller::new().unwrap(), Watch::default());
        watch.follow(&poller, waker, Interest::Read, 0).unwrap();
        let mut ready = Vec::new();
        poller.wait(&mut ready, None).unwrap();
        ready.len() == 1
    };
    let waits: [fn(&Waker) -> bool; 2] = [any, poller];
    for wait in waits {
        let waker = Arc::new(Waker::new().unwrap());
        let (waiting, (done, ended)) = (waker.clone(), mpsc::channel());
        std::thread::spawn(move || done.send(wait(&waiting)));
        std::thread::sleep(Duration::from_millis(50));
        waker.wake();
        assert_eq!(ended.recv_timeout(WAIT), Ok(true));
    }
}

#[cfg(unix)]
#[test]
fn signals_during_a_wait_do_not_start_its_timeout_over() {
    let timeout = Duration::from_millis(200);
    let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let waiter = std::thread::spawn(move || {
        let started = Instant::now();
        assert!(!readable(&socket, timeout).unwrap());
        started.elapsed()
    });
    crate::test_sockets::interrupt(&waiter, WAIT);
    let waited = waiter.join().unwrap();
    assert!(
        waited < WAIT,
        "신호가 올 때마다 대기를 처음부터 다시 시작했습니다: {waited:?}"
    );
}
