use super::*;

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::Relaxed;

#[test]
fn a_socket_reconnects_in_its_own_place() {
    static PLACES: Places = Places::new();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let source = SocketAddr::from(([0, 0, 0, 0], 0));
    let start = || crate::tcp::start_connect(addr, source);
    let mut socket = Socket::open_in(&PLACES, 1, start).unwrap();
    let full = Socket::open_in(&PLACES, 1, start).unwrap_err();
    assert!(is_shortage(&full));
    socket
        .reconnect(addr, source)
        .expect("자리가 모두 찼다고 실패한 연결을 바꾸지 못했습니다");
    drop(socket);

    let mut socket = Socket::open_in(&PLACES, 1, || crate::udp::outgoing(source)).unwrap();
    socket.connect(addr).unwrap();
    socket
        .reopen(source)
        .expect("자리가 모두 찼다고 소켓을 바꾸지 못했습니다");
    assert!(socket.peer_addr().is_err(), "소켓이 바뀌지 않았습니다");
    assert_eq!(PLACES.left(1), 0);
}

#[test]
fn a_shortage_closes_idle_sockets_of_every_owner_listed() {
    static HELD: [AtomicUsize; 2] = [AtomicUsize::new(2), AtomicUsize::new(1)];
    fn close(owner: usize) -> bool {
        let one_less = |held: usize| held.checked_sub(1);
        HELD[owner].fetch_update(Relaxed, Relaxed, one_less).is_ok()
    }
    static FIRST: IdleSockets = IdleSockets::new(|| close(0));
    static SECOND: IdleSockets = IdleSockets::new(|| close(1));
    let held = || HELD.each_ref().map(|held| held.load(Relaxed));

    assert!(!close_idle(), "소켓을 쥔 곳이 아직 없습니다");
    for owner in [&FIRST, &SECOND, &FIRST] {
        owner.close_on_shortage();
    }
    for left in [[1, 1], [0, 1], [0, 0]] {
        assert!(close_idle());
        assert_eq!(held(), left);
    }
    assert!(!close_idle(), "닫을 소켓이 없는데 닫았다고 알렸습니다");

    HELD.iter().for_each(|held| held.store(2, Relaxed));
    close_all_idle();
    assert_eq!(held(), [0, 0]);
}
