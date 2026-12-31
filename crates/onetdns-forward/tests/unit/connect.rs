use super::*;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::time::Duration;

#[test]
fn upstream_connections_send_without_waiting_for_acks() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let stream = connect_upstream(
        listener.local_addr().unwrap(),
        Instant::now() + Duration::from_secs(3),
    )
    .unwrap();
    assert!(stream.get_ref().nodelay().unwrap());
}

#[test]
fn a_trial_source_stays_on_its_thread() {
    let upstream: SocketAddr = "192.0.2.1:853".parse().unwrap();
    let running = outgoing_bind(upstream);
    let trial = trial_query_source(Some(Ipv4Addr::new(127, 0, 0, 2)), None);
    assert_eq!(outgoing_bind(upstream), "127.0.0.2:0".parse().unwrap());
    let elsewhere = std::thread::spawn(move || outgoing_bind(upstream))
        .join()
        .unwrap();
    assert_eq!(
        elsewhere, running,
        "준비 중인 주소로 다른 스레드의 질의가 나갑니다"
    );
    drop(trial);
    assert_eq!(outgoing_bind(upstream), running);
}

#[test]
fn a_changed_source_reaches_a_thread_that_has_read_the_last_one() {
    let upstream: SocketAddr = "[2001:db8::1]:853".parse().unwrap();
    let unset = outgoing_bind(upstream);
    std::thread::spawn(|| set_query_source(None, Some(Ipv6Addr::LOCALHOST)))
        .join()
        .unwrap();
    assert_eq!(outgoing_bind(upstream), "[::1]:0".parse().unwrap());
    set_query_source(None, None);
    assert_eq!(outgoing_bind(upstream), unset);
}

#[test]
fn query_source_bind_selection() {
    let v4srv: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let v6srv: SocketAddr = "[2001:4860:4860::8888]:53".parse().unwrap();

    assert_eq!(pick_bind(v4srv, None, None).ip(), Ipv4Addr::UNSPECIFIED);
    assert_eq!(pick_bind(v6srv, None, None).ip(), Ipv6Addr::UNSPECIFIED);

    let s4 = Ipv4Addr::new(10, 1, 2, 3);
    assert_eq!(pick_bind(v4srv, Some(s4), None).ip(), s4);

    assert_eq!(pick_bind(v6srv, Some(s4), None).ip(), Ipv6Addr::UNSPECIFIED);

    assert_eq!(pick_bind(v4srv, Some(s4), None).port(), 0);
}
