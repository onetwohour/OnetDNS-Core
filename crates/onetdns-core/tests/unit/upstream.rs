use super::*;

#[test]
fn a_socket_reconnects_in_its_own_place() {
    static PLACES: Places = Places::new();
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let source = SocketAddr::from(([0, 0, 0, 0], 0));
    let start = || crate::tcp::start_connect(addr, source);
    let mut socket = Socket::open_in(&PLACES, 1, start).unwrap();
    assert!(Socket::open_in(&PLACES, 1, start).is_err());
    socket
        .reconnect(addr, source)
        .expect("자리가 모두 찼다고 실패한 연결을 바꾸지 못했습니다");
}
