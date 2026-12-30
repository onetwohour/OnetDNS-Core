use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::{mpsc, Arc};
use std::time::Instant;

#[test]
fn waits_for_a_datagram_and_times_out_without_one() {
    let socket = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let started = Instant::now();
    assert!(!readable(&socket, Duration::from_millis(30)).unwrap());
    assert!(started.elapsed() >= Duration::from_millis(25));

    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    sender.send_to(b"x", socket.local_addr().unwrap()).unwrap();
    assert!(readable(&socket, Duration::from_secs(5)).unwrap());
}

#[test]
fn any_ready_wakes_for_any_watched_socket() {
    let quiet = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let busy = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let reading = |sockets: &[&UdpSocket], timeout| {
        any_ready(
            sockets
                .iter()
                .map(|socket| (*socket as &dyn AsSocket, Interest::Read)),
            timeout,
        )
    };
    let started = Instant::now();
    assert!(!reading(&[&quiet, &busy], Duration::from_millis(30)).unwrap());
    assert!(started.elapsed() >= Duration::from_millis(25));

    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    sender.send_to(b"x", busy.local_addr().unwrap()).unwrap();
    assert!(reading(&[&quiet, &busy], Duration::from_secs(5)).unwrap());

    assert!(
        reading(&[&quiet; MAX_WATCHED + 1], Duration::ZERO).is_err(),
        "감시 상한을 넘는 소켓 목록을 받았습니다"
    );
}

#[test]
fn a_write_interest_wakes_for_room_to_write_and_a_read_one_does_not() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _accepted = listener.accept().unwrap();
    assert!(writable(&stream, Duration::from_secs(5)).unwrap());
    let started = Instant::now();
    assert!(!any_ready(
        [(&stream as &dyn AsSocket, Interest::Read)],
        Duration::from_millis(30)
    )
    .unwrap());
    assert!(started.elapsed() >= Duration::from_millis(25));
    assert!(any_ready(
        [(&stream as &dyn AsSocket, Interest::Write)],
        Duration::from_secs(5)
    )
    .unwrap());
}

fn reading(socket: &impl AsSocket) -> (&dyn AsSocket, Interest) {
    (socket, Interest::Read)
}

#[test]
fn a_poll_set_tells_which_socket_woke_it() {
    let sockets: Vec<_> = (0..MAX_WATCHED * 4)
        .map(|_| crate::udp::bind(([127, 0, 0, 1], 0)).unwrap())
        .collect();
    let mut set = PollSet::default();
    let started = Instant::now();
    set.wait(sockets.iter().map(reading), Duration::from_millis(30))
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(25));
    assert!((0..sockets.len()).all(|i| !set.ready(i)));

    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let last = sockets.len() - 1;
    sender
        .send_to(b"x", sockets[last].local_addr().unwrap())
        .unwrap();
    set.wait(sockets.iter().map(reading), Duration::from_secs(5))
        .unwrap();
    assert!(set.ready(last), "데이터가 온 소켓을 알려 주지 않았습니다");
    assert!(
        (0..last).all(|i| !set.ready(i)),
        "조용한 소켓을 깨어난 것으로 보았습니다"
    );
}

#[test]
fn a_poll_set_watches_each_socket_for_its_own_interest() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let _accepted = listener.accept().unwrap();
    let quiet = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut set = PollSet::default();
    set.wait(
        [
            reading(&quiet),
            (&stream as &dyn AsSocket, Interest::Read),
            (&stream as &dyn AsSocket, Interest::Write),
        ],
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(set.ready(2), "쓸 자리가 생긴 연결을 알려 주지 않았습니다");
    assert!(
        !set.ready(0) && !set.ready(1),
        "읽을 것이 없는 소켓을 깨어난 것으로 보았습니다"
    );
}

const SOON: Duration = Duration::from_secs(5);

fn waited(poller: &Poller, timeout: Duration) -> Vec<Ready> {
    let mut ready = Vec::new();
    poller.wait(&mut ready, Some(timeout)).unwrap();
    ready
}

/// Linux reports a closed socket until a child process that another test is starting lets go of it.
fn assert_settles_on(poller: &Poller, mut expected: Vec<u32>) {
    expected.sort_unstable();
    let started = Instant::now();
    loop {
        let ready = waited(poller, Duration::from_millis(30));
        let mut tags: Vec<u32> = ready.iter().map(|ready| ready.tag).collect();
        tags.sort_unstable();
        if tags == expected {
            return;
        }
        assert!(started.elapsed() < SOON, "{tags:?} != {expected:?}");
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
    assert_eq!(waited(&poller, Duration::from_millis(30)), []);
    assert!(started.elapsed() >= Duration::from_millis(25));

    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    sender
        .send_to(b"x", sockets[1].local_addr().unwrap())
        .unwrap();
    let ready = Ready {
        socket: handle(&sockets[1]),
        tag: 1,
    };
    for _ in 0..2 {
        assert_eq!(waited(&poller, SOON), [ready]);
    }
    sockets[1].recv(&mut [0]).unwrap();
    assert_eq!(waited(&poller, Duration::ZERO), []);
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
    watch.follow(&poller, &stream, Interest::Read, 9).unwrap();
    assert_eq!(tags(waited(&poller, SOON)), [9]);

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
            socket: handle(&stream),
            tag: 8
        }],
        "바뀐 소켓을 등록하지 않았습니다"
    );
    watch.end(&poller, &stream).unwrap();
    assert_eq!(tags(waited(&poller, Duration::ZERO)), []);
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
    assert_eq!(waited(&poller, SOON).len(), 1);
    let (open, watch) = readable(4);
    drop(closed);
    assert_settles_on(&poller, vec![4]);
    drop((open, watch));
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
        let tags = waited(&poller, SOON).into_iter().map(|ready| ready.tag);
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
        assert!(readable(&socket, SOON).unwrap());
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
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let peer = crate::test_sockets::deadline_accept(&listener);
    let poller = Poller::new().unwrap();
    let mut watch = Watch::default();
    watch.follow(&poller, &stream, Interest::Read, 5).unwrap();
    drop(peer);
    assert_eq!(waited(&poller, SOON).len(), 1);
}

#[test]
fn a_waker_ends_waits_until_it_is_cleared() {
    let waker = Waker::new().unwrap();
    let poller = Poller::new().unwrap();
    let mut watch = Watch::default();
    watch
        .follow(&poller, waker.socket(), Interest::Read, 6)
        .unwrap();
    assert_eq!(waited(&poller, Duration::ZERO), []);
    std::thread::scope(|scope| {
        scope.spawn(|| waker.wake());
        assert_eq!(waited(&poller, SOON).len(), 1);
    });
    // On Unix more than the stream has room for. Windows may still deliver some after the clear.
    let wakes = if cfg!(unix) { 1000 } else { 1 };
    for _ in 0..wakes {
        waker.wake();
    }
    assert_eq!(waited(&poller, SOON).len(), 1);
    waker.clear();
    assert_eq!(waited(&poller, Duration::ZERO), []);
}

#[test]
fn a_waker_ends_a_wait_without_a_limit() {
    let poll_set = |waker: &Waker| {
        let mut set = PollSet::default();
        set.wait([reading(waker.socket())], Duration::MAX).unwrap();
        set.ready(0)
    };
    let poller = |waker: &Waker| {
        let (poller, mut watch) = (Poller::new().unwrap(), Watch::default());
        let socket = waker.socket();
        watch.follow(&poller, socket, Interest::Read, 0).unwrap();
        let mut ready = Vec::new();
        poller.wait(&mut ready, None).unwrap();
        ready.len() == 1
    };
    let waits: [fn(&Waker) -> bool; 2] = [poll_set, poller];
    for wait in waits {
        let waker = Arc::new(Waker::new().unwrap());
        let (waiting, (done, ended)) = (waker.clone(), mpsc::channel());
        std::thread::spawn(move || done.send(wait(&waiting)));
        std::thread::sleep(Duration::from_millis(50));
        waker.wake();
        assert_eq!(ended.recv_timeout(SOON), Ok(true));
    }
}

#[test]
/// A peer that keeps a socket readable would otherwise wake every wait at once.
fn a_paced_wait_starts_no_sooner_than_its_pace_after_the_last() {
    let sockets: Vec<_> = (0..256)
        .map(|_| crate::udp::bind(([127, 0, 0, 1], 0)).unwrap())
        .collect();
    let sender = crate::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    sender
        .send_to(b"x", sockets[0].local_addr().unwrap())
        .unwrap();
    let mut poll = PacedPoll::default();
    let started = Instant::now();
    for _ in 0..2 {
        poll.wait(sockets.iter().map(reading), Duration::from_secs(5))
            .unwrap();
        assert!(poll.ready(0) && !poll.ready(1));
    }
    assert!(
        started.elapsed() >= PACE_PER_SOCKET * 256,
        "앞 대기가 지켜본 소켓 수만큼 쉬지 않고 다시 기다렸습니다: {:?}",
        started.elapsed()
    );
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
    // A wait that starts over at each signal is still waiting when these stop.
    crate::test_sockets::interrupt(&waiter, timeout * 20);
    let waited = waiter.join().unwrap();
    assert!(
        waited < timeout * 10,
        "신호가 올 때마다 대기를 처음부터 다시 시작했습니다: {waited:?}"
    );
}
