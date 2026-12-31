use std::time::Instant;

use super::*;
use crate::testing::{loopback_client, query_wire, LOOPBACK};

fn listener() -> (UdpSocket, SocketAddr) {
    let sock = onetdns_core::udp::bind(LOOPBACK).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let addr = sock.local_addr().unwrap();
    (sock, addr)
}

fn fill(batch: &mut Batch, sock: &UdpSocket) {
    let arrived = onetdns_core::poll::readable(sock, Duration::from_secs(5));
    assert!(arrived.unwrap(), "데이터그램이 오지 않았습니다");
    #[cfg(windows)]
    batch.wait(sock);
    #[cfg(unix)]
    batch.take(sock);
}

fn answered(client: &UdpSocket) -> Option<Vec<u8>> {
    let mut wire = [0u8; 512];
    let (len, _) = client.recv_from(&mut wire).ok()?;
    Some(wire[..len].to_vec())
}

#[test]
fn each_answer_goes_to_the_source_that_asked() {
    let (sock, addr) = listener();
    let clients: Vec<_> = (0..4u16)
        .map(|id| {
            let client = loopback_client();
            client.send_to(&query_wire(id, "a.example"), addr).unwrap();
            client
        })
        .collect();
    let mut batch = Batch::new(clients.len() + 1);
    let mut seen = 0;
    let started = Instant::now();
    while seen < clients.len() {
        fill(&mut batch, &sock);
        batch.answer(&sock, |packet, _, out| {
            seen += 1;
            out.clear();
            out.push_bytes(packet);
            packet[1] != 1
        });
    }
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(4),
        "배치가 찰 때까지 {took:?} 동안 기다렸습니다"
    );
    for (id, client) in (0u16..).zip(&clients) {
        if id == 1 {
            client
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
        }
        let expected = (id != 1).then(|| query_wire(id, "a.example"));
        assert_eq!(answered(client), expected, "클라이언트 {id}");
    }
}

#[test]
fn a_datagram_longer_than_a_query_shows_and_costs_no_pause() {
    let (sock, addr) = listener();
    let client = loopback_client();
    let mut batch = Batch::new(1);
    let long = vec![0u8; MAX_UDP_REQUEST + 100];
    let mut lengths = Vec::new();
    let mut fastest = Duration::MAX;
    for _ in 0..20 {
        client.send_to(&long, addr).unwrap();
        let started = Instant::now();
        fill(&mut batch, &sock);
        fastest = fastest.min(started.elapsed());
        batch.answer(&sock, |packet, _, _| {
            lengths.push(packet.len());
            false
        });
    }
    assert!(
        fastest < RECV_ERROR_PAUSE,
        "너무 긴 데이터그램마다 수신을 쉬었습니다: {fastest:?}"
    );
    assert!(
        lengths.iter().all(|&len| len > MAX_UDP_REQUEST),
        "잘린 데이터그램이 질의로 보입니다: {lengths:?}"
    );
    client.send_to(&query_wire(5, "a.example"), addr).unwrap();
    fill(&mut batch, &sock);
    let mut kept = None;
    batch.answer(&sock, |packet, _, _| {
        kept = Some(packet.to_vec());
        false
    });
    assert_eq!(kept, Some(query_wire(5, "a.example")));
}

#[cfg(unix)]
#[test]
fn taking_from_a_quiet_socket_returns_at_once_and_leaves_it_blocking() {
    let (sock, addr) = listener();
    let mut batch = Batch::new(2);
    let started = Instant::now();
    batch.take(&sock);
    assert!(started.elapsed() < Duration::from_secs(1));
    batch.answer(&sock, |_, _, _| panic!("온 적 없는 데이터그램입니다"));

    let client = loopback_client();
    let late = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        client.send_to(&query_wire(1, "a.example"), addr).unwrap();
    });
    let received = sock.recv_from(&mut [0u8; 512]);
    assert!(received.is_ok(), "수신 소켓이 논블로킹으로 남았습니다");
    late.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn an_answer_that_cannot_go_out_does_not_hold_up_the_rest() {
    use std::sync::Mutex;

    static FAILED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let (sock, addr) = listener();
    let clients = [(); 3].map(|()| loopback_client());
    let ask = || {
        for (id, client) in (0u16..).zip(&clients) {
            client.send_to(&query_wire(id, "a.example"), addr).unwrap();
        }
    };
    ask();
    let mut batch = Batch::new(clients.len());
    fill(&mut batch, &sock);
    while batch.received < clients.len() {
        ask();
        fill(&mut batch, &sock);
    }
    let others = [0, 2].map(|at| address(&batch.sources[at]).unwrap());
    // SAFETY: a zeroed port is still a sockaddr_in.
    let unreachable =
        unsafe { &mut *std::ptr::from_mut(&mut batch.sources[1]).cast::<libc::sockaddr_in>() };
    unreachable.sin_port = 0;
    onetdns_core::log::set_sink(Some(Box::new(|record| {
        FAILED.lock().unwrap().push(record.fields.to_string());
    })));
    batch.answer(&sock, |packet, _, out| {
        out.clear();
        out.push_bytes(packet);
        true
    });
    onetdns_core::log::set_sink(None);
    let failed = FAILED.lock().unwrap();
    let named = |fields: &String| fields.contains("client=127.0.0.1:0 ");
    assert!(failed.iter().any(named), "{failed:?}");
    for client in &clients {
        if others.contains(&client.local_addr().unwrap()) {
            let failure = "보내지 못한 답 하나가 나머지를 막았습니다";
            assert!(answered(client).is_some(), "{failure}");
        }
    }
}
