use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Barrier;
use std::time::Duration;

use onetdns_proto::{RData, Record, RecordType};

use crate::authority::query_server;
use crate::testing::{answer_for, query};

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
fn a_large_authority_query_is_grouped_like_any_other() {
    let server = SocketAddr::from(([192, 0, 2, 1], 53));
    let large = |id| {
        let mut request =
            Message::query(id, Name::from_str("large.example").unwrap(), RecordType::A);
        request.additionals.push(Record::new(
            Name::root(),
            0,
            RData::Unknown(65_000, vec![0; 60_000]),
        ));
        request
    };
    let first = AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &large(1), true);
    assert!(first.is_some(), "큰 질의가 묶이지 않았습니다");
    assert_eq!(
        first,
        AuthorityQueryKey::from_request(server, AuthorityTransport::Udp, &large(2), true),
        "ID 만 다른 큰 질의가 다른 비행으로 나갑니다"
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
