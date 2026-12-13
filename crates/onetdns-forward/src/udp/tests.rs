use super::*;
use std::net::Ipv4Addr;

use onetdns_proto::{Name, RData, RecordType};

use crate::authority::query_server;
use crate::testing::{answer_for, query};

#[test]
/// A single port makes spoofing easier to match.
fn udp_socket_pool_grows_to_distinct_ports_before_reusing() {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let mut ports = std::collections::HashSet::new();
    for _ in 0..UDP_SOCKET_POOL_SIZE {
        let socket = take_pooled_udp_socket(bind, false).unwrap();
        assert_eq!(socket.uses, 1, "상한 전에는 매번 새 소켓을 바인드한다");
        ports.insert(socket.sock.local_addr().unwrap().port());
        return_pooled_udp_socket(bind, socket);
    }
    assert_eq!(
        ports.len(),
        UDP_SOCKET_POOL_SIZE,
        "보유 포트가 서로 달라야 질의별 선택에 엔트로피가 생긴다"
    );

    let socket = take_pooled_udp_socket(bind, false).unwrap();
    assert!(socket.uses >= 2, "상한 후에는 보유 소켓을 재사용");
    assert!(ports.contains(&socket.sock.local_addr().unwrap().port()));
    return_pooled_udp_socket(bind, socket);
}

#[test]
fn a_pooled_socket_is_handed_out_in_the_mode_asked_for() {
    let bind: SocketAddr = "127.0.0.4:0".parse().unwrap();
    let mut buf = [0u8; 16];
    let sockets: Vec<_> = (0..UDP_SOCKET_POOL_SIZE)
        .map(|_| take_pooled_udp_socket(bind, true).unwrap())
        .collect();
    for socket in &sockets {
        assert_eq!(
            socket.sock.recv_from(&mut buf).unwrap_err().kind(),
            ErrorKind::WouldBlock,
            "논블로킹으로 달라고 했는데 기다렸습니다"
        );
    }
    for socket in sockets {
        return_pooled_udp_socket(bind, socket);
    }

    let socket = take_pooled_udp_socket(bind, false).unwrap();
    assert!(socket.uses >= 2, "풀에 돌려준 소켓을 다시 받지 못했습니다");
    socket
        .sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let started = Instant::now();
    assert!(socket.sock.recv_from(&mut buf).is_err());
    assert!(
        started.elapsed() >= Duration::from_millis(40),
        "논블로킹으로 쓴 소켓이 블로킹으로 돌아오지 않았습니다"
    );
}

#[test]
fn cached_receive_timeout_never_outlives_the_deadline() {
    let ms = Duration::from_millis;

    assert!(!rcv_timeout_reusable(None, ms(2000)));

    assert!(rcv_timeout_reusable(Some(ms(2000)), ms(2000)));
    assert!(rcv_timeout_reusable(
        Some(ms(2000)),
        ms(2000) + Duration::from_micros(900)
    ));

    assert!(!rcv_timeout_reusable(Some(ms(2000)), ms(1999)));

    assert!(!rcv_timeout_reusable(Some(ms(500)), ms(2000)));

    assert!(!rcv_timeout_reusable(
        Some(ms(2000)),
        Duration::from_micros(10)
    ));
}

#[test]
fn udp_socket_pool_retires_by_use_count() {
    let bind: SocketAddr = "127.0.0.2:0".parse().unwrap();
    let mut socket = take_pooled_udp_socket(bind, false).unwrap();

    socket.uses = UDP_SOCKET_POOL_MAX_USES;
    return_pooled_udp_socket(bind, socket);
    let next = take_pooled_udp_socket(bind, false).unwrap();
    assert_eq!(next.uses, 1, "수명 소진 후 새 소켓");
    drop(next);
}

#[test]
fn failed_exchange_does_not_leak_pool_capacity() {
    let bind: SocketAddr = "127.0.0.3:0".parse().unwrap();

    for _ in 0..(UDP_SOCKET_POOL_SIZE * 2) {
        let socket = take_pooled_udp_socket(bind, false).unwrap();
        assert_eq!(socket.uses, 1, "실패가 반복되면 매번 새 포트");
        discard_pooled_udp_socket(bind, socket);
    }
    let (_, owned) = udp_pool_counts(bind);
    assert_eq!(owned, 0, "보유 수가 새지 않는다");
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

#[test]
/// The last of four SAD DNS defenses. No answer means the port may have been observed;
/// returning the socket to the pool would send the next query from the same port and extend the
/// observation window. Socket reuse looks like a harmless saving of a bind call, so this pins
/// it.
fn unanswered_exchange_never_parks_its_socket_for_reuse() {
    let responder = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = responder.local_addr().unwrap();
    let bind = outgoing_bind(server);
    let idle_now = || udp_pool_counts(bind).0;

    let dead = {
        let closed = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        addr
    };
    let request = query("unanswered.example");
    let wire = request.try_encode().unwrap();

    let before = idle_now();
    for _ in 0..UDP_SOCKET_POOL_SIZE * 2 {
        let result = udp_exchange(
            dead,
            &wire,
            request.header.id,
            &request,
            Duration::from_millis(50),
            false,
        );
        assert!(result.is_err(), "죽은 업스트림에서 답이 오면 안 된다");
    }
    assert_eq!(
        idle_now(),
        before,
        "답을 못 받은 소켓이 풀에 들어갔습니다. 다음 질의가 관측된 포트로 나갑니다"
    );

    let worker = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, client) = responder.recv_from(&mut buf).unwrap();
        let parsed = Message::parse(&buf[..n]).unwrap();
        responder
            .send_to(
                &answer_for(&parsed, Ipv4Addr::new(203, 0, 113, 9))
                    .try_encode()
                    .unwrap(),
                client,
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });
    udp_exchange(
        server,
        &wire,
        request.header.id,
        &request,
        Duration::from_secs(1),
        false,
    )
    .expect("살아 있는 업스트림에는 답이 온다");
    worker.join().unwrap();
    assert!(
        idle_now() > before,
        "성공한 교환마저 풀에 안 들어가면 위 단언이 아무것도 지키지 않는다"
    );
}

#[test]
fn a_reused_timeout_ending_before_the_deadline_does_not_end_the_exchange() {
    let responder = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let dest = responder.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut buf = [0u8; 16];
        let (_, from) = responder.recv_from(&mut buf).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        responder.send_to(b"answer", from).unwrap();
    });

    let bind = outgoing_bind(dest);
    let mut socket = take_pooled_udp_socket(bind, false).unwrap();
    // The cache claims what the deadline leaves, so the loop keeps the socket's real timeout,
    // which ends long before the answer arrives.
    let budget = Duration::from_secs(2);
    socket
        .sock
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    socket.rcv_timeout = Some(budget);
    let deadline = Instant::now() + budget + Duration::from_millis(1);
    let answer = socket.roundtrip(dest, b"query", deadline, |bytes| {
        (bytes == b"answer").then_some(())
    });
    discard_pooled_udp_socket(bind, socket);
    worker.join().unwrap();
    assert_eq!(
        answer,
        Ok(()),
        "소켓 타임아웃이 마감보다 먼저 끝나도 교환은 이어져야 합니다"
    );
}
