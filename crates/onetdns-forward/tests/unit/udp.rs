use super::*;

use std::net::Ipv4Addr;
use std::sync::mpsc::{channel, TryRecvError};

use onetdns_proto::{Message, Name, RData, RecordType};

use onetdns_core::test_time::WAIT;

use crate::deadline::{deadline_after, INITIAL_RTO};
use crate::testing::{answer_for, answer_once, assert_port_free, query};
use crate::validate_response;

fn ask(server: SocketAddr, request: &Message, timeout: Duration) -> Result<Message, ForwardError> {
    let wire = request.try_encode().unwrap();
    let deadline = deadline_after(timeout);
    udp_roundtrip(server, &wire, deadline, INITIAL_RTO, |bytes| {
        let answer = Message::parse_udp_reply(bytes, None)?;
        validate_response(request, &answer, Some(request.header.id)).ok()?;
        Some(answer)
    })
}

#[test]
fn an_answered_exchange_lets_go_of_its_port() {
    let (server, asked) = answer_once(Ipv4Addr::new(203, 0, 113, 9));
    ask(server, &query("port.example"), WAIT).expect("답이 와야 합니다");
    assert_port_free(asked.join().unwrap().port());
}

#[test]
fn a_query_that_was_lost_goes_out_again_as_it_was() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let addr = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let [lost, again] = [(); 2].map(|()| {
            let mut buf = [0; 512];
            let (len, from) = socket.recv_from(&mut buf).unwrap();
            (buf[..len].to_vec(), from)
        });
        let request = Message::parse(&again.0).unwrap();
        let answer = answer_for(&request, Ipv4Addr::new(203, 0, 113, 10));
        let wire = answer.try_encode().unwrap();
        socket.send_to(&wire, again.1).unwrap();
        (lost, again)
    });

    let started = Instant::now();
    ask(addr, &query("lost.example"), WAIT).expect("답이 없는 질의를 다시 보내지 않았습니다");
    assert!(started.elapsed() >= INITIAL_RTO);
    let (lost, again) = server.join().unwrap();
    assert_eq!(lost, again, "처음과 다른 질의나 포트로 다시 보냈습니다");
}

#[test]
fn invalid_udp_flood_cannot_extend_query_deadline() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let (asked, asking) = channel::<()>();
    let server = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (len, client) = socket.recv_from(&mut buf).unwrap();
        let request = Message::parse(&buf[..len]).unwrap();
        let mut response = Message::default();
        response.header.id = request.header.id.wrapping_add(1);
        response.header.response = true;
        response.question = request.question.clone();
        let wire = response.try_encode().unwrap();
        let since = Instant::now();
        while asking.try_recv() == Err(TryRecvError::Empty) {
            assert!(since.elapsed() < WAIT, "쏟아지는 답이 기한을 늘렸습니다");
            let _ = socket.send_to(&wire, client);
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    let request = Message::query(
        0x6161,
        Name::from_str("flood.example").unwrap(),
        RecordType::A,
    );
    let result = ask(addr, &request, Duration::from_millis(120));
    drop(asked);
    assert!(matches!(result, Err(ForwardError::Timeout)));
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

    let response = ask(server, &query("source.example"), WAIT).unwrap();
    assert!(matches!(
        &response.answers[0].rdata,
        RData::A(ip) if *ip == Ipv4Addr::new(203, 0, 113, 67)
    ));
    worker.join().unwrap();
}
