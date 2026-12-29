use super::*;
use std::net::Ipv4Addr;

use onetdns_proto::{Name, RData, RecordType};

use crate::authority::query_server;
use crate::testing::{answer_for, answer_once, assert_port_free, query};

#[test]
fn a_query_socket_is_opened_in_the_mode_asked_for() {
    let silent = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let dest = silent.local_addr().unwrap();
    let mut buf = [0u8; 16];

    let socket = query_socket(dest, true).unwrap();
    socket.send_to(b"q", dest).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let started = Instant::now();
    assert!(socket.recv_from(&mut buf).is_err());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "논블로킹으로 달라고 했는데 기다렸습니다"
    );

    let socket = query_socket(dest, false).unwrap();
    socket.send_to(b"q", dest).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let started = Instant::now();
    assert!(socket.recv_from(&mut buf).is_err());
    assert!(
        started.elapsed() >= Duration::from_millis(40),
        "블로킹으로 달라고 했는데 기다리지 않았습니다"
    );
}

#[test]
fn an_answered_exchange_lets_go_of_its_port() {
    let (server, asked) = answer_once(Ipv4Addr::new(203, 0, 113, 9));
    let request = query("port.example");
    let wire = request.try_encode().unwrap();
    udp_exchange(
        server,
        &wire,
        request.header.id,
        &request,
        Duration::from_secs(1),
        false,
    )
    .expect("답이 와야 합니다");
    assert_port_free(asked.join().unwrap().port());
}

#[test]
fn invalid_udp_flood_cannot_extend_query_deadline() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (len, client) = socket.recv_from(&mut buf).unwrap();
        let request = Message::parse(&buf[..len]).unwrap();
        let mut response = Message::default();
        response.header.id = request.header.id.wrapping_add(1);
        response.header.response = true;
        response.questions = request.questions.clone();
        let wire = response.try_encode().unwrap();
        let until = Instant::now() + Duration::from_millis(500);
        while Instant::now() < until {
            let _ = socket.send_to(&wire, client);
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    let request = Message::query(
        0x6161,
        Name::from_str("flood.example").unwrap(),
        RecordType::A,
    );
    let started = Instant::now();
    let result = query_server(addr, &request, Duration::from_millis(120));
    assert!(matches!(result, Err(ForwardError::Timeout)));
    assert!(started.elapsed() < Duration::from_millis(350));
    server.join().unwrap();
}

#[test]
fn udp_query_ignores_valid_looking_response_from_wrong_source() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = socket.local_addr().unwrap();
    let attacker = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let worker = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, client) = socket.recv_from(&mut buf).unwrap();
        let request = Message::parse(&buf[..n]).unwrap();
        attacker
            .send_to(
                &answer_for(&request, Ipv4Addr::new(203, 0, 113, 66))
                    .try_encode()
                    .unwrap(),
                client,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(10));
        socket
            .send_to(
                &answer_for(&request, Ipv4Addr::new(203, 0, 113, 67))
                    .try_encode()
                    .unwrap(),
                client,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });

    let response = query_server(server, &query("source.example"), Duration::from_secs(1)).unwrap();
    assert!(matches!(
        &response.answers[0].rdata,
        RData::A(ip) if *ip == Ipv4Addr::new(203, 0, 113, 67)
    ));
    worker.join().unwrap();
}
