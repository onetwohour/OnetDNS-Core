//! A binary of its own, as these tests take every upstream socket in the process.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_core::test_sockets::{alone, every_upstream_place, tcp_udp_pair};
use onetdns_core::upstream::{left, limit};
use onetdns_forward::reactor::{Completion, ForwardReactor, Submit};
use onetdns_forward::{ConnectionExchange, Forwarder, Upstream, MIN_PATIENCE};
use onetdns_proto::{Message, Name, RData, Record, RecordType};

const PATIENCE: Duration = Duration::from_secs(30);
const SLOW: u16 = 500;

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

fn name(id: u16) -> Name {
    Name::from_str(&format!("q{id}.test.")).unwrap()
}

fn upstream() -> (UdpSocket, SocketAddr) {
    let (listener, server, address) = tcp_udp_pair();
    server.set_read_timeout(Some(PATIENCE)).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut len = [0; 2];
        while stream.read_exact(&mut len).is_ok() {
            let mut query = vec![0; usize::from(u16::from_be_bytes(len))];
            stream.read_exact(&mut query).unwrap();
            if Message::parse(&query).unwrap().questions[0].name == name(SLOW) {
                std::thread::sleep(5 * MIN_PATIENCE);
            }
            let answer = answer(&query);
            let len = u16::try_from(answer.len()).unwrap().to_be_bytes();
            stream.write_all(&[&len[..], &answer].concat()).unwrap();
        }
    });
    (server, address)
}

fn asked(server: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0; 512];
    let (n, from) = server.recv_from(&mut buf).unwrap();
    (buf[..n].to_vec(), from)
}

fn forwarder(upstream: Upstream) -> Arc<Forwarder> {
    Arc::new(Forwarder::with_upstreams(vec![upstream], PATIENCE))
}

fn submit(reactor: &mut ForwardReactor, forwarder: &Arc<Forwarder>, id: u16) {
    let request = Message::query(id, name(id), RecordType::A);
    let submitted = reactor.submit(forwarder, &request, u64::from(id), Instant::now());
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
    submit(&mut reactor, &forwarder(Upstream::udp(address)), 0);
    let _held = every_upstream_place();
    let (query, from) = asked(&server);
    server.send_to(&cut_short(&query), from).unwrap();
    all_answered(&mut reactor, &poller, 1);
}

#[test]
fn a_kept_connection_gives_up_its_place() {
    let _alone = alone();
    let before = left();
    let (_, address) = upstream();
    let request = Message::query(0, name(0), RecordType::A);
    let exchange = ConnectionExchange::tcp(address, &request, PATIENCE);
    exchange.unwrap().run(&request).unwrap();
    assert_eq!(left(), before - 1);
    assert_eq!(
        every_upstream_place().len(),
        limit(),
        "질의가 없는 연결이 자리를 쥐고 있습니다"
    );
}

#[test]
fn an_idle_link_gives_up_its_place() {
    let _alone = alone();
    let (server, address) = upstream();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    submit(&mut reactor, &forwarder(Upstream::tcp(address)), 0);
    all_answered(&mut reactor, &poller, 1);
    let mut held = every_upstream_place();
    assert_eq!(held.len(), limit() - 1, "답한 연결을 남기지 않았습니다");

    submit(&mut reactor, &forwarder(Upstream::udp(address)), 1);
    let (query, from) = asked(&server);
    server.send_to(&answer(&query), from).unwrap();
    all_answered(&mut reactor, &poller, 1);

    let (_, address) = upstream();
    held.extend(every_upstream_place());
    held.pop();
    submit(&mut reactor, &forwarder(Upstream::tcp(address)), 2);
    all_answered(&mut reactor, &poller, 1);
    assert_eq!(left(), 1, "질의가 없는 연결이 마지막 자리를 쥐고 있습니다");
}

#[test]
fn a_query_waits_on_a_connection_that_is_behind_when_no_other_can_open() {
    let _alone = alone();
    let (_, address) = upstream();
    let forwarder = forwarder(Upstream::tcp(address));
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    for id in 0..2 {
        submit(&mut reactor, &forwarder, id);
        all_answered(&mut reactor, &poller, 1);
    }
    let _held = every_upstream_place();
    submit(&mut reactor, &forwarder, SLOW);
    reactor.advance(&[], Instant::now());
    std::thread::sleep(2 * MIN_PATIENCE);
    submit(&mut reactor, &forwarder, 2);
    all_answered(&mut reactor, &poller, 2);
}

#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn idle_sockets_give_up_their_places() {
    const BURST: u16 = 24;
    let _alone = alone();
    let (server, address) = upstream();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);

    let over_udp = forwarder(Upstream::udp(address));
    for id in 0..BURST {
        submit(&mut reactor, &over_udp, id);
    }
    let asked: Vec<_> = (0..BURST).map(|_| asked(&server)).collect();
    for (query, from) in asked {
        server.send_to(&answer(&query), from).unwrap();
    }
    all_answered(&mut reactor, &poller, usize::from(BURST));
    let taken = every_upstream_place();
    assert!(
        taken.len() > limit() / 2,
        "몰린 질의가 끝난 뒤에도 소켓이 자리를 쥐고 있습니다"
    );

    submit(&mut reactor, &forwarder(Upstream::tcp(address)), BURST);
    all_answered(&mut reactor, &poller, 1);
}
