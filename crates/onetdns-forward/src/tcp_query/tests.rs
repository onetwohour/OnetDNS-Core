use super::*;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use onetdns_core::test_sockets::deadline_accept;
use onetdns_proto::{Message, Name, RecordType};

use crate::tcp_query::tcp_exchange;
use crate::testing::{spawn_tcp_answerer, AfterAnswer};
use crate::ForwardError;

fn ask_over_tcp(addr: SocketAddr, id: u16) -> Result<Message, ForwardError> {
    let request = Message::query(id, Name::from_str("pool.example").unwrap(), RecordType::A);
    let wire = request.try_encode().unwrap();
    tcp_exchange(addr, &wire, id, &request, Duration::from_secs(2))
}

#[test]
/// A new connection costs another handshake round trip, which every query pays on networks
/// where UDP 53 is blocked and authoritative servers are asked over TCP.
fn tcp_exchange_reuses_the_connection_to_the_same_server() {
    let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::AnswerAgain);
    ask_over_tcp(addr, 0x7001).expect("첫 질의");
    ask_over_tcp(addr, 0x7002).expect("둘째 질의");
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
/// Authoritative servers may close idle connections within seconds; if a closed kept connection
/// failed the query or waited for the timeout, reuse would do harm.
fn tcp_exchange_retries_on_a_new_connection_when_the_kept_one_was_closed() {
    let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::Close);
    ask_over_tcp(addr, 0x7003).expect("첫 질의");
    std::thread::sleep(Duration::from_millis(50));
    let started = Instant::now();
    ask_over_tcp(addr, 0x7004).expect("둘째 질의");
    assert!(started.elapsed() < Duration::from_millis(300));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[test]
/// Some authoritative servers acknowledge a second query on a connection but never answer it.
/// Once one does, its later queries go on new connections instead of waiting on a kept one.
fn tcp_exchange_stops_reusing_connections_a_server_leaves_unanswered() {
    let (addr, accepted) = spawn_tcp_answerer(AfterAnswer::Ignore);
    ask_over_tcp(addr, 0x7005).expect("첫 질의");
    ask_over_tcp(addr, 0x7006).expect("답하지 않으면 새 연결로 다시 물어야 합니다");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    let started = Instant::now();
    ask_over_tcp(addr, 0x7007).expect("셋째 질의");
    assert!(
        started.elapsed() < Duration::from_millis(300),
        "이어 둔 연결을 기다리지 않아야 합니다"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

#[test]
fn tcp_slow_drip_cannot_extend_query_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).unwrap();
        let mut wire = vec![0; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut wire).unwrap();
        let request = Message::parse(&wire).unwrap();
        let mut response = Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.questions = request.questions.clone();
        let wire = response.try_encode().unwrap();
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .unwrap();
        for byte in wire {
            if stream.write_all(&[byte]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    });

    let request = Message::query(
        0x5151,
        Name::from_str("slow.example").unwrap(),
        RecordType::A,
    );
    let wire = request.try_encode().unwrap();
    let started = Instant::now();
    let result = tcp_exchange(
        addr,
        &wire,
        request.header.id,
        &request,
        Duration::from_millis(120),
    );
    assert!(matches!(result, Err(ForwardError::Timeout)));
    assert!(started.elapsed() < Duration::from_millis(500));
    server.join().unwrap();
}
