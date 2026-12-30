//! Forwarding with every upstream socket taken. That leaves none for anything else in the process,
//! so this binary holds only these tests and runs them one at a time.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_core::test_sockets::{alone, every_upstream_place, tcp_udp_pair};
use onetdns_forward::reactor::{Completion, ForwardReactor, Submit};
use onetdns_forward::{Forwarder, Upstream};
use onetdns_proto::{Message, Name, RData, Record, RecordType};

const PATIENCE: Duration = Duration::from_secs(30);

fn answer(query: &[u8]) -> Vec<u8> {
    let mut answer = Message::parse(query).unwrap();
    answer.header.response = true;
    answer.answers.push(Record::new(
        answer.questions[0].name.clone(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 7)),
    ));
    answer.try_encode().unwrap()
}

fn cut_short(query: &[u8]) -> Vec<u8> {
    let mut answer = Message::parse(query).unwrap();
    answer.header.response = true;
    answer.header.truncated = true;
    answer.try_encode().unwrap()
}

/// An upstream over UDP that the test answers for, and over TCP one that answers one query and
/// keeps the connection.
fn upstream() -> (UdpSocket, SocketAddr) {
    let (listener, server, address) = tcp_udp_pair();
    server.set_read_timeout(Some(PATIENCE)).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut len = [0; 2];
        stream.read_exact(&mut len).unwrap();
        let mut query = vec![0; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut query).unwrap();
        let answer = answer(&query);
        let len = u16::try_from(answer.len()).unwrap().to_be_bytes();
        stream.write_all(&[&len[..], &answer].concat()).unwrap();
        let _ = stream.read(&mut [0]);
    });
    (server, address)
}

fn asked(server: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0; 512];
    let (n, from) = server.recv_from(&mut buf).unwrap();
    (buf[..n].to_vec(), from)
}

fn submit(reactor: &mut ForwardReactor, upstream: Upstream, id: u16) {
    let forwarder = Arc::new(Forwarder::with_upstreams(vec![upstream], PATIENCE));
    let name = Name::from_str(&format!("q{id}.test.")).unwrap();
    let request = Message::query(id, name, RecordType::A);
    let submitted = reactor.submit(&forwarder, &request, u64::from(id), Instant::now());
    assert!(matches!(submitted, Submit::Accepted));
}

fn all_answered(reactor: &mut ForwardReactor, poller: &Poller, count: usize) {
    let mut ready = Vec::new();
    loop {
        let now = Instant::now();
        reactor.advance(&ready, now);
        if reactor.done.len() == count {
            break;
        }
        let wake = reactor
            .next_wake()
            .expect("질의가 끝나지 않은 채 멈췄습니다");
        let left = wake.saturating_duration_since(now);
        poller.wait(&mut ready, Some(left)).unwrap();
    }
    for completion in reactor.done.drain(..) {
        match completion {
            Completion::Answer(..) => {}
            Completion::Fail(id, error) => panic!("질의 {id}이 실패했습니다: {error}"),
        }
    }
}

#[test]
fn an_answer_cut_short_is_asked_for_over_tcp_without_a_second_socket() {
    let _alone = alone();
    let (server, address) = upstream();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    submit(&mut reactor, Upstream::udp(address), 0);
    let _held = every_upstream_place();
    let (query, from) = asked(&server);
    server.send_to(&cut_short(&query), from).unwrap();
    all_answered(&mut reactor, &poller, 1);
}

#[test]
fn a_kept_connection_gives_up_its_place() {
    let _alone = alone();
    let before = onetdns_core::upstream::left();
    let (_, address) = upstream();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    submit(&mut reactor, Upstream::tcp(address), 0);
    all_answered(&mut reactor, &poller, 1);
    assert_eq!(onetdns_core::upstream::left(), before - 1);
    assert_eq!(
        every_upstream_place().len(),
        onetdns_core::upstream::limit(),
        "질의가 없는 연결이 자리를 쥐고 있습니다"
    );
}

/// Elsewhere a socket cannot change its port, and closes with its query.
#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn idle_sockets_give_up_their_places() {
    const BURST: u16 = 24;
    let _alone = alone();
    let (server, address) = upstream();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);

    for id in 0..BURST {
        submit(&mut reactor, Upstream::udp(address), id);
    }
    let asked: Vec<_> = (0..BURST).map(|_| asked(&server)).collect();
    for (query, from) in asked {
        server.send_to(&answer(&query), from).unwrap();
    }
    all_answered(&mut reactor, &poller, usize::from(BURST));
    let taken = every_upstream_place();
    assert!(
        taken.len() > onetdns_core::upstream::limit() / 2,
        "몰린 질의가 끝난 뒤에도 소켓이 자리를 쥐고 있습니다"
    );

    submit(&mut reactor, Upstream::tcp(address), BURST);
    all_answered(&mut reactor, &poller, 1);
}
