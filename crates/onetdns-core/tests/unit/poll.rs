use super::*;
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

fn reading(socket: &UdpSocket) -> (&dyn AsSocket, Interest) {
    (socket, Interest::Read)
}

#[test]
fn a_poll_set_tells_which_socket_woke_it_and_a_bell_ends_its_wait() {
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

    let bell = Bell::new().unwrap();
    let addr = bell.addr();
    let ringer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        ring(addr);
    });
    let started = Instant::now();
    set.wait([reading(bell.socket())], Duration::from_secs(5))
        .unwrap();
    assert!(
        set.ready(0) && started.elapsed() < Duration::from_secs(2),
        "ring 으로 보낸 데이터그램이 기다림을 끝내야 합니다"
    );
    ringer.join().unwrap();
    bell.drain();
    set.wait([reading(bell.socket())], Duration::ZERO).unwrap();
    assert!(
        !set.ready(0),
        "drain 으로 비운 Bell 은 다시 깨우지 않아야 합니다"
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
