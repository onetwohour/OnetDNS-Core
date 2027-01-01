//! A binary of its own, as these tests use up what the whole process shares.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::memory::{Holder, Share};
use onetdns_core::poll::Poller;
use onetdns_core::test_sockets::{alone, every_upstream_place, tcp_udp_pair};
use onetdns_core::upstream::{left, limit};
use onetdns_forward::reactor::{
    Completion, ForwardReactor, RelayError, RelayRequest, RelayServer, Relayed, Submit,
};
use onetdns_forward::{ConnectionExchange, Forwarder, Upstream, MIN_PATIENCE};
use onetdns_http2::{AppResponse, HttpReply, ObliviousMedia, TestServer};
use onetdns_proto::{Message, Name, RData, Record, RecordType};
use onetdns_tls::{server_handshake, Identity, ServerConfig, TlsStream, TrustStore};

const PATIENCE: Duration = Duration::from_secs(30);
const SLOW: u16 = 500;

fn answer(query: &[u8]) -> Vec<u8> {
    let mut answer = Message::parse(query).unwrap();
    answer.header.response = true;
    answer.answers.push(Record::new(
        answer.asked().name.clone(),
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
            if Message::parse(&query).unwrap().asked().name == name(SLOW) {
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

fn accepted(reactor: &mut ForwardReactor, forwarder: &Arc<Forwarder>, id: u16) -> bool {
    let request = Message::query(id, name(id), RecordType::A);
    let submitted = reactor.submit(forwarder, &request, u64::from(id), Instant::now());
    matches!(submitted, Submit::Accepted)
}

fn submit(reactor: &mut ForwardReactor, forwarder: &Arc<Forwarder>, id: u16) {
    assert!(accepted(reactor, forwarder, id));
}

fn all_answered(reactor: &mut ForwardReactor, poller: &Poller, count: usize) {
    wait_for(reactor, poller, count);
    for completion in reactor.done.drain(..) {
        if let Completion::Fail(id, error) = completion {
            panic!("질의 {id}이 실패했습니다: {error}");
        }
    }
}

fn wait_for(reactor: &mut ForwardReactor, poller: &Poller, count: usize) {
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
fn a_burst_leaves_few_sockets_behind_it() {
    let _alone = alone();
    let before = left();
    let (server, address) = upstream();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let forwarder = forwarder(Upstream::udp(address));
    let burst = (0..).take_while(|&id| accepted(&mut reactor, &forwarder, id));
    let burst = burst.count();
    for _ in 0..burst {
        let (query, from) = asked(&server);
        server.send_to(&answer(&query), from).unwrap();
    }
    all_answered(&mut reactor, &poller, burst);
    let kept = before - left();
    assert!(kept <= 8 && burst > 8, "{kept} of {burst}");
}

#[test]
fn a_kept_connection_gives_up_its_place() {
    let _alone = alone();
    let before = left();
    let (_, address) = upstream();
    let request = Message::query(0, name(0), RecordType::A);
    let exchange = ConnectionExchange::tcp(address, &request, PATIENCE, Instant::now());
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

fn odoh_target(answer: Vec<u8>) -> (SocketAddr, Arc<RelayServer>) {
    let pair = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
    let certificate = pair.cert.der().to_vec();
    let trust = TrustStore::from_ders([certificate.as_slice()]);
    let identity = Identity::from_pkcs8(vec![certificate], &pair.key_pair.serialize_der());
    let tls = ServerConfig::new(identity.unwrap()).with_alpn(vec![b"h2".to_vec()]);
    let tls = Arc::new(tls);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let conn = server_handshake(&mut stream, tls).unwrap();
        let _ = TestServer::new("/", |_, _| Err("404"))
            .oblivious_by(&|_| {
                AppResponse::Http(HttpReply::sealed(ObliviousMedia::Odoh, answer.clone()))
            })
            .h2(&mut TlsStream::new(conn, stream));
    });
    let (name, path) = ("dns.test".into(), "/".into());
    let server = RelayServer::new(name, path, ObliviousMedia::Odoh, Arc::new(trust));
    (addr, Arc::new(server))
}

fn relay(
    reactor: &mut ForwardReactor,
    poller: &Poller,
    (addr, to): &(SocketAddr, Arc<RelayServer>),
) -> Result<Relayed, RelayError> {
    let request = RelayRequest {
        to: to.clone(),
        addr: *addr,
        message: b"sealed".to_vec(),
        timeout: PATIENCE,
    };
    let submitted = reactor.relay(&Arc::new(request), 1, Instant::now());
    assert!(matches!(submitted, Submit::Accepted));
    wait_for(reactor, poller, 1);
    match reactor.done.pop() {
        Some(Completion::Relayed(1, relayed)) => relayed,
        _ => panic!("릴레이가 끝나지 않았습니다"),
    }
}

#[test]
fn a_relay_and_a_query_take_the_places_of_each_others_idle_connections() {
    let _alone = alone();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let (_, address) = upstream();
    submit(&mut reactor, &forwarder(Upstream::tcp(address)), 0);
    all_answered(&mut reactor, &poller, 1);
    let _held = every_upstream_place();

    let target = odoh_target(b"opened".to_vec());
    assert_eq!(
        relay(&mut reactor, &poller, &target),
        Ok(Relayed::Message(b"opened".to_vec())),
        "릴레이가 쉬는 연결의 자리를 얻지 못했습니다"
    );

    let (_, address) = upstream();
    submit(&mut reactor, &forwarder(Upstream::tcp(address)), 1);
    all_answered(&mut reactor, &poller, 1);
}

#[test]
fn a_relay_without_memory_for_its_answer_keeps_the_connection() {
    const FRAMES: usize = 2 * 16_384;
    let _alone = alone();
    let poller = Poller::new().unwrap();
    let mut reactor = ForwardReactor::new(&poller);
    let target = odoh_target(vec![7; FRAMES]);
    let budget = Holder::UpstreamResponses.budget();
    let taken = [budget.limit(), 1].map(|bytes| {
        let share = Share::new(budget.clone());
        assert!(share.resize(0, bytes));
        share
    });
    assert_eq!(
        relay(&mut reactor, &poller, &target),
        Err(RelayError::ProxyInternal)
    );
    drop(taken);
    assert_eq!(
        relay(&mut reactor, &poller, &target),
        Ok(Relayed::Message(vec![7; FRAMES])),
        "연결을 다시 쓰지 못했습니다"
    );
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
