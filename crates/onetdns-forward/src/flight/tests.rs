use super::*;
use std::net::Ipv4Addr;
use std::sync::Barrier;

use onetdns_proto::{RData, Record, RecordType};

use crate::authority::query_server;
use crate::testing::{answer_for, query};

#[test]
fn authority_single_flight_state_is_bounded_without_breaking_existing_sharing() {
    let mut flights = AuthorityFlights {
        cap: MAX_AUTHORITY_FLIGHTS,
        map: HashedMap::default(),
    };
    for index in 0..MAX_AUTHORITY_FLIGHTS {
        let key = authority_flights().hashed(AuthorityQueryKey {
            server: SocketAddr::from(([192, 0, 2, 1], 53)),
            transport: AuthorityTransport::Udp,
            normalized_wire: index.to_be_bytes().to_vec().into(),
        });
        assert!(flights.acquire(&key).is_some());
    }

    let existing_key = flights.map.keys().next().unwrap().clone();
    let existing = flights.map.get(&existing_key).unwrap().clone();
    let shared = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let (shared, leader) = flights.acquire(&existing_key).unwrap();
                assert!(!leader);
                shared
            })
            .join()
            .unwrap()
    });
    assert!(Arc::ptr_eq(&existing, &shared));

    let overflow = authority_flights().hashed(AuthorityQueryKey {
        server: SocketAddr::from(([192, 0, 2, 2], 53)),
        transport: AuthorityTransport::Udp,
        normalized_wire: b"overflow".to_vec().into(),
    });
    assert!(flights.acquire(&overflow).is_none());
    assert_eq!(flights.map.len(), MAX_AUTHORITY_FLIGHTS);
}

#[test]
fn wire_key_matches_message_key_and_collapses_case() {
    let server = SocketAddr::from(([192, 0, 2, 7], 53));
    let upper = query("MiXeD.Example");
    let lower = query("mixed.example");
    let wire_upper = upper.try_encode().unwrap();
    let wire_lower = lower.try_encode().unwrap();

    let by_wire_upper =
        AuthorityQueryKey::from_wire(server, AuthorityTransport::Udp, &wire_upper, true).unwrap();
    let by_wire_lower =
        AuthorityQueryKey::from_wire(server, AuthorityTransport::Udp, &wire_lower, true).unwrap();
    let by_message =
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &upper, true).unwrap();
    assert_eq!(by_wire_upper, by_wire_lower);
    assert_eq!(by_wire_upper, by_message);

    let exact_upper =
        AuthorityQueryKey::from_wire(server, AuthorityTransport::Udp, &wire_upper, false).unwrap();
    let exact_lower =
        AuthorityQueryKey::from_wire(server, AuthorityTransport::Udp, &wire_lower, false).unwrap();
    assert_ne!(exact_upper, exact_lower);
    assert_eq!(
        exact_upper,
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &upper, false).unwrap()
    );
}

#[test]
/// Waiting on itself would hang.
fn same_thread_leader_flight_is_bypassed_not_joined() {
    let server = SocketAddr::from(([192, 0, 2, 1], 53));
    let request = Message::query(1, Name::from_str("nest.example").unwrap(), RecordType::A);
    let key = authority_flights().hashed(
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &request, true).unwrap(),
    );
    let unbounded = || AuthorityFlights {
        cap: usize::MAX,
        map: HashedMap::default(),
    };
    let mut flights = unbounded();

    let (leader_flight, leader) = flights.acquire(&key).unwrap();
    assert!(leader);

    assert!(flights.acquire(&key).is_none());
    assert_eq!(leader_flight.waiters.load(Ordering::SeqCst), 0);

    let other = std::thread::spawn(move || {
        let mut flights = unbounded();
        let request = Message::query(2, Name::from_str("cross.example").unwrap(), RecordType::A);
        let key = authority_flights().hashed(
            AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &request, true)
                .unwrap(),
        );
        let _ = flights.acquire(&key).unwrap();
        (flights, key)
    });
    let (mut flights, key) = other.join().unwrap();
    let (cross_flight, leader) = flights.acquire(&key).unwrap();
    assert!(!leader);
    assert_eq!(cross_flight.waiters.load(Ordering::SeqCst), 1);
}

#[test]
fn oversized_authority_queries_bypass_global_single_flight_state() {
    let server = SocketAddr::from(([192, 0, 2, 1], 53));
    let mut request = Message::query(1, Name::from_str("large.example").unwrap(), RecordType::A);
    request.additionals.push(Record::new(
        Name::root(),
        0,
        RData::Unknown(65_000, vec![0; MAX_AUTHORITY_FLIGHT_KEY_BYTES + 1]),
    ));
    assert!(
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &request, true).is_none()
    );
}

#[test]
fn authority_single_flight_key_preserves_raw_qname_octets() {
    let server = SocketAddr::from(([192, 0, 2, 1], 53));
    let request = |id, label| {
        Message::query(
            id,
            Name::from_labels(vec![vec![label]]).unwrap(),
            RecordType::A,
        )
    };

    let first =
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &request(1, 0xff), true)
            .unwrap();
    let second =
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &request(2, 0xfe), true)
            .unwrap();
    assert_ne!(first, second);

    let upper = Message::query(3, Name::from_str("WWW.example").unwrap(), RecordType::A);
    let lower = Message::query(4, Name::from_str("www.EXAMPLE").unwrap(), RecordType::A);
    assert_eq!(
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &upper, true),
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &lower, true)
    );
}

#[test]
fn concurrent_identical_authority_queries_share_one_exchange() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = socket.local_addr().unwrap();
    let exchanges = Arc::new(AtomicUsize::new(0));
    let server_exchanges = exchanges.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let Ok(request) = Message::parse(&buf[..n]) else {
                continue;
            };
            server_exchanges.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            let response = answer_for(&request, Ipv4Addr::new(198, 51, 100, 53));
            let _ = socket.send_to(&response.try_encode().unwrap(), from);
        }
    });

    let start = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for id in [0x2001, 0x2002] {
        let start = start.clone();
        handles.push(std::thread::spawn(move || {
            let request = Message::query(id, Name::from_str("com").unwrap(), RecordType::NS);
            start.wait();
            query_server(server, &request, Duration::from_secs(2)).unwrap()
        }));
    }

    start.wait();
    let responses: Vec<Message> = handles
        .into_iter()
        .map(|handle| handle.join().expect("authority worker"))
        .collect();

    assert_eq!(exchanges.load(Ordering::SeqCst), 1);
    assert_eq!(responses[0].header.id, 0x2001);
    assert_eq!(responses[1].header.id, 0x2002);
}

#[test]
fn waiting_follower_is_still_woken_when_leader_completes() {
    let flight = Arc::new(AuthorityFlight::new());
    let follower_flight = flight.clone();

    flight.waiters.fetch_add(1, Ordering::SeqCst);

    let follower = std::thread::spawn(move || {
        follower_flight
            .wait(Duration::from_secs(5))
            .expect("리더 완료로 깨어나야")
            .header
            .id
    });

    std::thread::sleep(Duration::from_millis(150));
    let mut answer = Message::default();
    answer.header.id = 0x4242;
    flight.complete(Ok(answer));

    assert_eq!(follower.join().expect("팔로워 스레드"), 0x4242);
}

#[test]
fn completion_without_waiters_is_still_observed_by_late_callers() {
    let flight = AuthorityFlight::new();
    let mut answer = Message::default();
    answer.header.id = 0x5151;
    flight.complete(Ok(answer));

    assert_eq!(flight.waiters.load(Ordering::SeqCst), 0);
    let seen = flight.wait(Duration::from_millis(50)).expect("즉시 관측");
    assert_eq!(seen.header.id, 0x5151);
}
