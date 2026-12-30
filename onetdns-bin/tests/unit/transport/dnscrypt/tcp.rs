use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::Ordering;

use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_core::unix_now;
use onetdns_dnscrypt::client::{Certificate, Session as Sealer};
use onetdns_dnscrypt::RESOLVER_MAGIC;
use onetdns_proto::{Message, RecordType};
use onetdns_runtime::stream::{StreamListener, TestSession};
use onetdns_runtime::DNSCRYPT_TCP_MAX;
use onetdns_security::IpAcl;

use super::*;
use crate::testing::{error_count, upstream_answering};
use crate::transport::testing::{
    connect, counting, framed, handler, handler_with, listen_to, memory_per_connection, Taking,
    ANSWER,
};

const PROVIDER: &str = "2.dnscrypt-cert.test";

fn provider() -> Provider {
    Provider::generate(PROVIDER, 3_600)
}

fn listen(provider: &Provider, handler: Arc<NativeServer>, relay: Option<Relay>) -> StreamListener {
    let server = Server {
        provider: provider.clone(),
        handler: handler.clone(),
        relay: relay.map(Arc::new),
    };
    listen_to(DnscryptTcp(Arc::new(server)), handler)
}

fn sealer(provider: &Provider) -> Sealer {
    let now = u32::try_from(unix_now()).unwrap();
    let key = provider.provider_public_key();
    Sealer::new(&Certificate::verify(&provider.cert_bytes(), &key, now).unwrap()).unwrap()
}

fn send(stream: &mut TcpStream, packet: &[u8]) {
    let mut message = Vec::new();
    push(packet, &mut message);
    // A server that has closed already shows in what is received.
    let _ = stream.write_all(&message);
}

/// All that comes until the server closes: at most one packet, behind its length.
fn received(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let _ = stream.read_to_end(&mut bytes);
    let (len, packet) = bytes.split_first_chunk()?;
    assert_eq!(usize::from(u16::from_be_bytes(*len)), packet.len());
    Some(packet.to_vec())
}

/// The answer to `query`, sealed into a packet of at least `len` bytes.
fn ask(listener: &StreamListener, sealer: &Sealer, query: &[u8], len: usize) -> Option<Message> {
    let mut stream = connect(listener.addr());
    let (packet, nonce) = sealer.seal(query, len);
    send(&mut stream, &packet);
    let answer = sealer.open(&received(&mut stream)?, &nonce).unwrap();
    Some(Message::parse(&answer).unwrap())
}

fn query(name: &str) -> Vec<u8> {
    framed(7, name, RecordType::A).split_off(2)
}

fn certificate_lookup() -> Vec<u8> {
    framed(9, PROVIDER, RecordType::TXT).split_off(2)
}

#[test]
fn a_query_is_answered_whether_the_upstream_or_the_filter_answers_it() {
    let provider = provider();
    let listener = listen(&provider, handler(), None);
    let sealer = sealer(&provider);
    let answer = ask(&listener, &sealer, &query("a.test"), 256).unwrap();
    assert_eq!(answer.header.id, 7);
    assert_eq!(answer.answers[0].rdata, onetdns_proto::RData::A(ANSWER));
    let blocked = ask(&listener, &sealer, &query("blocked.test"), 256).unwrap();
    assert_eq!(blocked.header.rcode, 3);
}

fn service(provider: &Provider, handler: Arc<NativeServer>) -> DnscryptTcp {
    DnscryptTcp(Arc::new(Server {
        provider: provider.clone(),
        handler,
        relay: None,
    }))
}

#[test]
fn a_packet_waits_for_its_turn_and_its_query_for_room_in_the_lane() {
    let provider = provider();
    let lane = Arc::new(Taking::default());
    let service = service(&provider, handler());
    let mut session = TestSession::open(&service, lane.clone()).unwrap();
    let sealer = sealer(&provider);
    let query = query("a.test");
    let (packet, nonce) = sealer.seal(&query, 256);
    let mut message = Vec::new();
    push(&packet, &mut message);

    let by = session.queries.at(1) + MESSAGE_DEADLINE;
    session.queries.turn = false;
    for (second, piece) in [(1, &message[..1]), (2, &message[1..9])] {
        session.queries.move_to(second);
        assert_eq!(session.receive(piece), Next::Input);
        assert_eq!(session.session.deadline(), Some(by));
    }
    assert_eq!(session.receive(&message[9..]), Next::Handshake);
    session.queries.turn = true;
    assert_eq!(session.receive(b""), Next::Room);
    assert_eq!(session.session.held(), query.len());
    assert_eq!(session.session.deadline(), None);
    lane.room.store(1, Ordering::Relaxed);
    assert_eq!(session.receive(b""), Next::End);
    let answer = sealer.open(&session.out[2..], &nonce);
    assert_eq!(answer, Some(query));
}

#[test]
fn a_connection_fits_its_place() {
    let bytes = memory_per_connection(service(&provider(), handler()), |stream| stream);
    assert!(bytes <= CONNECTION_BYTES / 2, "{bytes}바이트");
}

#[test]
fn a_listed_client_opens_no_session() {
    let listed = vec!["127.0.0.0/8".parse().unwrap()];
    let acl = IpAcl::allow_all().with_drop(listed);
    let handler = handler_with(acl, upstream_answering(ANSWER));
    let service = service(&provider(), handler.clone());
    assert!(TestSession::open(&service, handler).is_none());
}

#[test]
fn a_connection_carries_one_query() {
    let provider = provider();
    let listener = listen(&provider, handler(), None);
    let (packet, _) = sealer(&provider).seal(&query("blocked.test"), 256);
    let mut stream = connect(listener.addr());
    let mut twice = Vec::new();
    push(&packet, &mut twice);
    push(&packet, &mut twice);
    stream.write_all(&twice).unwrap();
    assert!(received(&mut stream).is_some());
}

#[test]
fn the_longest_packet_arrives_in_pieces() {
    let provider = provider();
    let listener = listen(&provider, handler(), None);
    let longest = LARGEST_PACKET / 64 * 64;
    assert!(ask(&listener, &sealer(&provider), &query("a.test"), longest).is_some());
}

/// Clients need the certificate before they can seal a query.
#[test]
fn a_certificate_lookup_is_answered() {
    let listener = listen(&provider(), handler(), None);
    let mut stream = connect(listener.addr());
    let lookup = certificate_lookup();
    send(&mut stream, &lookup);
    let answer = received(&mut stream).unwrap();
    assert_eq!(answer[..2], lookup[..2]);
    assert!(answer.windows(4).any(|window| window == b"DNSC"));
}

#[test]
fn a_client_the_server_refuses_gets_no_certificate() {
    let loopback = || vec!["127.0.0.0/8".parse().unwrap()];
    let upstream = upstream_answering(ANSWER);
    for acl in [
        IpAcl::allow_all().with_drop(loopback()),
        IpAcl::new(Vec::new(), loopback(), true),
    ] {
        let listener = listen(&provider(), handler_with(acl, upstream), None);
        let mut stream = connect(listener.addr());
        send(&mut stream, &certificate_lookup());
        assert_eq!(received(&mut stream), None);
    }
}

#[test]
fn what_is_no_query_gets_no_answer() {
    let provider = provider();
    let listener = listen(&provider, handler(), None);
    let sealer = sealer(&provider);
    let mut response = query("a.test");
    response[2] |= 0x80;
    for message in [&response[..], &query("a.test")[..11]] {
        assert!(ask(&listener, &sealer, message, 256).is_none());
    }
    let (mut damaged, _) = sealer.seal(&query("a.test"), 256);
    *damaged.last_mut().unwrap() ^= 1;
    let mut stream = connect(listener.addr());
    send(&mut stream, &damaged);
    assert_eq!(received(&mut stream), None);
}

#[test]
fn only_a_packet_cut_short_is_an_error() {
    let _counting = counting();
    let listener = listen(&provider(), handler(), None);
    let count = || error_count("dnscrypt", "connection");
    for (sent, errors) in [(&b""[..], 0), (&[0], 1), (&[0, 9, 1], 1), (&[0, 0], 1)] {
        let before = count();
        let mut stream = connect(listener.addr());
        stream.write_all(sent).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        assert_eq!(received(&mut stream), None);
        assert_eq!(count() - before, errors, "{sent:?}");
    }
}

#[test]
fn the_longest_answer_fits_its_length() {
    let provider = provider();
    let (mut packet, _) = sealer(&provider).seal(&query("a.test"), 256);
    let opened = open(&provider, &mut packet, LARGEST_PACKET, || true);
    let Some(Packet::Query(_, envelope)) = opened else {
        panic!("질의를 열지 못했습니다");
    };
    let mut out = b"before".to_vec();
    assert!(!seal(&envelope, &vec![0; DNSCRYPT_TCP_MAX + 1], &mut out));
    assert_eq!(out, b"before");
    assert!(seal(&envelope, &vec![0; DNSCRYPT_TCP_MAX], &mut out));
    let packet = &out[b"before".len() + 2..];
    assert_eq!(out[6..8], (packet.len() as u16).to_be_bytes());
}

#[test]
fn a_relayed_query_ends_with_its_answer_or_without_one() {
    let target = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = target.local_addr().unwrap();
    let relay = Relay::new(move |target| target == addr).unwrap();
    let listener = listen(&provider(), handler(), Some(relay));
    let (packet, _) = sealer(&provider()).seal(&query("a.test"), 256);

    let mut stream = connect(listener.addr());
    send(&mut stream, &relay::wrap(addr, &packet));
    let mut buf = [0; 512];
    let (len, from) = target.recv_from(&mut buf).unwrap();
    assert_eq!(buf[..len], packet);
    buf[..8].copy_from_slice(&RESOLVER_MAGIC);
    target.send_to(&buf[..len], from).unwrap();
    assert_eq!(received(&mut stream).as_deref(), Some(&buf[..len]));

    let mut stream = connect(listener.addr());
    send(&mut stream, &relay::wrap(listener.addr(), &packet));
    assert_eq!(received(&mut stream), None, "허용하지 않은 대상");

    drop(target);
    let mut stream = connect(listener.addr());
    send(&mut stream, &relay::wrap(addr, &packet));
    assert_eq!(received(&mut stream), None, "답하지 않는 대상");
}

#[test]
fn a_refused_client_is_not_relayed() {
    let target = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    target.set_nonblocking(true).unwrap();
    let relay = Relay::new(|_| true).unwrap();
    let acl = IpAcl::new(Vec::new(), vec!["127.0.0.0/8".parse().unwrap()], true);
    let handler = handler_with(acl, upstream_answering(ANSWER));
    let listener = listen(&provider(), handler, Some(relay));
    let (packet, _) = sealer(&provider()).seal(&query("a.test"), 256);
    let mut stream = connect(listener.addr());
    let target_addr = target.local_addr().unwrap();
    send(&mut stream, &relay::wrap(target_addr, &packet));
    assert_eq!(received(&mut stream), None);
    assert!(target.recv_from(&mut [0; 1]).is_err());
}
