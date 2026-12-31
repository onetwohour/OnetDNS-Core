use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::test_sockets::udp_server;
use onetdns_dnscrypt::client::Session as Sealer;
use onetdns_dnscrypt::relay::{Relay, MAX_PACKET};
use onetdns_dnscrypt::Provider;
use onetdns_proto::{Message, RData, Writer};
use onetdns_runtime::stream::StreamListener;
use onetdns_runtime::{Now, RequestCtx};
use onetdns_security::IpAcl;

use super::*;
use crate::cache::wire::WireEntryFactory;
use crate::native::testing::WireDisposition;
use crate::native::{Base, NativeServer};
use crate::resolver::testing::over;
use crate::testing::{answer_for, upstream_answering};
use crate::transport::dnscrypt::testing::{certificate_lookup, provider, query, sealer, server};
use crate::transport::testing::{handler, handler_with, listen_queries, ANSWER};

const CLIENT: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 5353);

fn service(provider: &Provider, handler: Arc<NativeServer>, relay: Option<Relay>) -> DnscryptUdp {
    DnscryptUdp(server(provider, handler, relay))
}

fn listen(provider: &Provider, handler: Arc<NativeServer>) -> StreamListener<UdpSocket> {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    listen_queries(socket, service(provider, handler.clone(), None), handler)
}

fn opened(service: &DnscryptUdp, packet: &[u8]) -> (&'static str, Vec<u8>) {
    let mut reply = Vec::new();
    let outcome = match service.open(&mut packet.to_vec(), CLIENT, &mut reply) {
        Opened::Ignore => "ignored",
        Opened::Reply => "certificate",
        Opened::Query { .. } => "query",
        Opened::Elsewhere(..) => "relayed",
    };
    (outcome, reply)
}

struct Client {
    socket: UdpSocket,
    sealer: Sealer,
}

impl Client {
    fn of(provider: &Provider, listener: &StreamListener<UdpSocket>) -> Self {
        let socket = onetdns_core::udp::connect(listener.addr()).unwrap();
        let sealer = sealer(provider);
        Self { socket, sealer }
    }

    fn receive(&self) -> Vec<u8> {
        let mut packet = [0; MAX_PACKET];
        self.socket
            .set_read_timeout(Some(crate::testing::WAIT))
            .unwrap();
        let len = self.socket.recv(&mut packet).expect("리스너의 답");
        packet[..len].to_vec()
    }

    fn ask(&self, query: &[u8], len: usize) -> Message {
        let (packet, nonce) = self.sealer.seal(query, len);
        self.socket.send(&packet).unwrap();
        let answer = self.receive();
        assert!(answer.len() <= packet.len(), "질의보다 긴 답을 보냈습니다");
        Message::parse(&self.sealer.open(&answer, &nonce).unwrap()).unwrap()
    }
}

#[test]
fn a_client_looks_up_the_certificate_and_asks() {
    let provider = provider();
    let listener = listen(&provider, handler());
    let client = Client::of(&provider, &listener);
    let lookup = certificate_lookup();
    client.socket.send(&lookup).unwrap();
    let answer = client.receive();
    assert_eq!(answer[..2], lookup[..2]);
    assert!(answer.windows(4).any(|window| window == b"DNSC"));

    let answer = client.ask(&query("a.test"), 256);
    assert_eq!(answer.answers[0].rdata, RData::A(ANSWER));
    let blocked = client.ask(&query("blocked.test"), 256);
    assert_eq!(blocked.header.rcode, 3);
}

#[test]
fn a_refused_client_gets_no_certificate_and_no_relay_and_a_dropped_one_nothing() {
    let provider = provider();
    let loopback = || vec!["127.0.0.0/8".parse().unwrap()];
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let (sealed, _) = sealer(&provider).seal(&query("a.test"), 256);
    let relayed = relay::wrap(target, &sealed);
    for (acl, expected) in [
        (IpAcl::allow_all(), ["certificate", "query", "relayed"]),
        (
            IpAcl::new(vec![], loopback(), true),
            ["ignored", "query", "ignored"],
        ),
        (IpAcl::allow_all().with_drop(loopback()), ["ignored"; 3]),
    ] {
        let relay = Relay::new(move |asked| asked == target).unwrap();
        let handler = handler_with(acl, upstream_answering(ANSWER));
        let service = service(&provider, handler, Some(relay));
        let packets = [&certificate_lookup(), &sealed, &relayed];
        assert_eq!(packets.map(|packet| opened(&service, packet).0), expected);
    }
}

#[test]
fn only_a_whole_query_to_an_allowed_target_is_relayed() {
    let provider = provider();
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let elsewhere: SocketAddr = "192.0.2.2:443".parse().unwrap();
    let relay = Relay::new(move |asked| asked == target).unwrap();
    let open = service(&provider, handler(), Some(relay));
    let (longest, _) = sealer(&provider).seal(&query("a.test"), MAX_PACKET);
    let wrapped = relay::wrap(target, &longest);
    assert!(wrapped.len() <= open.datagram_bytes());
    assert_eq!(opened(&open, &wrapped).0, "relayed");
    assert_eq!(
        opened(&open, &relay::wrap(elsewhere, &longest)).0,
        "ignored"
    );
    assert_eq!(
        opened(&open, &wrapped[..relay::ANON_MAGIC.len()]).0,
        "ignored"
    );

    let closed = service(&provider, handler(), None);
    assert_eq!(opened(&closed, &wrapped).0, "ignored");
}

#[test]
fn what_is_no_query_is_ignored() {
    let provider = provider();
    let service = service(&provider, handler(), None);
    let sealer = sealer(&provider);
    let mut response = query("a.test");
    response[2] |= 0x80;
    for message in [&response[..], &query("a.test")[..11]] {
        let (packet, _) = sealer.seal(message, 256);
        assert_eq!(opened(&service, &packet).0, "ignored");
    }
    let (mut damaged, _) = sealer.seal(&query("a.test"), 256);
    *damaged.last_mut().unwrap() ^= 1;
    for packet in [&damaged[..], &query("a.test"), b""] {
        assert_eq!(opened(&service, packet).0, "ignored");
    }
}

#[test]
fn an_answer_that_no_datagram_carries_is_not_sealed() {
    let provider = provider();
    let service = service(&provider, handler(), None);
    let (mut packet, _) = sealer(&provider).seal(&query("a.test"), 256);
    let len = packet.len();
    let mut reply = Vec::new();
    let mut open = || match service.open(&mut packet, CLIENT, &mut reply) {
        Opened::Query {
            limit, envelope, ..
        } => (limit, envelope),
        _ => panic!("질의를 열지 못했습니다"),
    };
    let (limit, envelope) = open();
    let mut out = Vec::new();
    assert!(service.seal(envelope, &mut vec![0; limit], &mut out));
    assert!(
        (len - 64..=len).contains(&out.len()),
        "{} / {len}",
        out.len()
    );

    let (mut packet, _) = sealer(&provider).seal(&query("a.test"), 256);
    let Opened::Query { envelope, .. } = service.open(&mut packet, CLIENT, &mut reply) else {
        panic!("질의를 열지 못했습니다");
    };
    out.clear();
    assert!(!service.seal(envelope, &mut vec![0; limit + 1], &mut out));
    assert!(out.is_empty());

    let mut relayed = b"sealed elsewhere".to_vec();
    assert!(service.seal(None, &mut relayed, &mut out));
    assert_eq!(out, b"sealed elsewhere");
}

fn caching(upstream: SocketAddr) -> Arc<NativeServer> {
    let forwarder = onetdns_forward::Forwarder::new(vec![upstream], crate::testing::WAIT);
    let layer = over(
        Base::from(forwarder),
        crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
    );
    let cache = layer.handle().clone();
    let server = NativeServer::over(
        Arc::new(onetdns_filter::SharedFilter::from_pointee(
            onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain),
        )),
        Arc::new(IpAcl::allow_all()),
        vec![],
        layer,
        60,
    );
    let factory = WireEntryFactory::new(0, 86_400);
    Arc::new(server.with_wire_fast_path(Some((factory, cache))))
}

#[test]
fn the_second_client_to_ask_is_answered_from_the_cache() {
    let asked = Arc::new(AtomicUsize::new(0));
    let upstream = udp_server(([127, 0, 0, 1], 0), {
        let asked = asked.clone();
        move |request: &Message| {
            asked.fetch_add(1, Ordering::Relaxed);
            answer_for(request, RData::A(ANSWER))
        }
    });
    let provider = provider();
    let listener = listen(&provider, caching(upstream));
    let answers = [(); 2].map(|()| {
        let client = Client::of(&provider, &listener);
        client.ask(&query("cached.test"), 256).answers[0]
            .rdata
            .clone()
    });
    assert_eq!(answers, [RData::A(ANSWER), RData::A(ANSWER)]);
    assert_eq!(asked.load(Ordering::Relaxed), 1);
}

#[test]
fn an_answer_too_long_for_do53_is_sent_whole_over_dnscrypt() {
    let upstream = udp_server(([127, 0, 0, 1], 0), |request: &Message| {
        let address = |last| RData::A(Ipv4Addr::new(192, 0, 2, last));
        let mut response = answer_for(request, address(0));
        for last in 1..40 {
            let mut record = response.answers[0].clone();
            record.rdata = address(last);
            response.answers.push(record);
        }
        response
    });
    let provider = provider();
    let handler = caching(upstream);
    let listener = listen(&provider, handler.clone());
    let query = query("many.test");
    let answer = Client::of(&provider, &listener).ask(&query, 1_100);
    assert!(!answer.header.truncated, "예산 안에 드는 답을 잘랐습니다");
    assert_eq!(answer.answers.len(), 40);
    let ctx = RequestCtx::new(CLIENT, Transport::Do53Udp);
    let mut out = Writer::with_limit(1_232);
    assert_eq!(
        handler.handle_wire_local(&query, &ctx, &mut out, Now::read()),
        WireDisposition::Fallback,
        "Do53 클라이언트가 받을 수 없는 답을 wire 경로로 내보냈습니다"
    );

    let answer = Client::of(&provider, &listener).ask(&query, 256);
    assert!(answer.header.truncated, "질의보다 긴 답을 보내려 했습니다");
}
