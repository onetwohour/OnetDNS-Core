//! What becomes of the sockets a reactor keeps for its next queries when upstream places are few.
//! Counting the places left takes them all, so this binary holds only this test.
#![cfg(any(target_os = "linux", target_os = "android"))]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_core::test_sockets::{every_upstream_place, lower_descriptor_limit};
use onetdns_core::upstream;
use onetdns_forward::reactor::{Completion, ForwardReactor, Submit};
use onetdns_forward::{Forwarder, Upstream};
use onetdns_proto::{Message, Name, RData, Record, RecordType};

const BURST: u16 = 24;
const PATIENCE: Duration = Duration::from_secs(5);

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

fn answer_once_over_tcp(address: SocketAddr) {
    let listener = TcpListener::bind(address).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut len = [0; 2];
        stream.read_exact(&mut len).unwrap();
        let mut query = vec![0; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut query).unwrap();
        let answer = answer(&query);
        let len = u16::try_from(answer.len()).unwrap().to_be_bytes();
        stream.write_all(&[&len[..], &answer].concat()).unwrap();
    });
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
            Completion::Retry(id) => panic!("질의 {id}이 블로킹 경로로 넘어갔습니다"),
        }
    }
}

#[test]
fn idle_sockets_give_up_their_places() {
    lower_descriptor_limit();
    let server = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = server.local_addr().unwrap();
    server.set_read_timeout(Some(PATIENCE)).unwrap();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);

    for id in 0..BURST {
        submit(&mut reactor, Upstream::udp(address), id);
    }
    let mut buf = [0; 512];
    let mut asked = || {
        let (n, from) = server.recv_from(&mut buf).unwrap();
        (answer(&buf[..n]), from)
    };
    let asked: Vec<_> = (0..BURST).map(|_| asked()).collect();
    for (answer, from) in asked {
        server.send_to(&answer, from).unwrap();
    }
    all_answered(&mut reactor, &poller, usize::from(BURST));
    let taken = every_upstream_place();
    assert!(
        taken.len() > upstream::limit() / 2,
        "몰린 질의가 끝난 뒤에도 소켓이 자리를 쥐고 있습니다"
    );

    answer_once_over_tcp(address);
    submit(&mut reactor, Upstream::tcp(address), BURST);
    all_answered(&mut reactor, &poller, 1);
}
