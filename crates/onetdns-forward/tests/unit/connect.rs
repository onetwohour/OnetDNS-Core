use super::*;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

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
/// A config on trial may still be refused, so only the preparing thread's lookups leave from
/// its address.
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
fn kept_connections_go_when_the_source_moves() {
    let mut pool: SourcedPool<u8, u8> = SourcedPool::default();
    pool.retire_moved();
    pool.insert(1, 1);
    pool.retire_moved();
    assert!(pool.contains_key(&1));
    let trial = trial_query_source(Some(Ipv4Addr::new(127, 0, 0, 2)), None);
    pool.retire_moved();
    assert!(pool.is_empty(), "옛 주소에서 연 연결을 다시 씁니다");
    pool.insert(2, 2);
    drop(trial);
    pool.retire_moved();
    assert!(pool.is_empty(), "준비 중이던 주소에서 연 연결이 남았습니다");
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
