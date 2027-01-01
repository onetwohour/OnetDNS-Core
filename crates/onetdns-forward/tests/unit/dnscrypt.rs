use super::*;
use crate::forwarder::Forwarder;
use crate::sealed::{Keeper, Sealer};
use crate::testing::reactor::Lane;
use crate::testing::sealing::landed;
use crate::upstream::Upstream;
use onetdns_core::test_time::wait_until;
use onetdns_core::Uptime;
use onetdns_dnscrypt::server::{open, Packet};
use onetdns_dnscrypt::Provider;
use onetdns_proto::Record;
use std::net::UdpSocket;
use std::sync::{Barrier, Mutex};

const PROVIDER: &str = "2.dnscrypt-cert.test";

struct TestServer {
    addr: SocketAddr,
    public_key: [u8; 32],
    udp_lookups: Arc<AtomicUsize>,
    tcp_lookups: Arc<AtomicUsize>,
    tcp_queries: Arc<AtomicUsize>,
    udp_queries: Arc<Mutex<Vec<usize>>>,
    ids: Arc<Mutex<Vec<u16>>>,
}

#[derive(Clone, Copy, PartialEq)]
enum LookupsOverUdp {
    Answered,
    CutShort,
    Lost,
}

struct Answers {
    answers: usize,
    lookups: Arc<AtomicUsize>,
    ids: Arc<Mutex<Vec<u16>>>,
}

impl Answers {
    fn reply(&self, provider: &Provider, packet: &mut [u8], largest: usize) -> Option<Vec<u8>> {
        match open(provider, packet, largest, || self.looked_up())? {
            Packet::Query(query, envelope) => {
                let mut sealed = Vec::new();
                let answer = self.resolve(query, envelope.longest_answer())?;
                envelope.seal(&answer, &mut sealed).then_some(sealed)
            }
            Packet::Certificate(answer) => Some(answer),
        }
    }

    fn resolve(&self, query: &[u8], budget: usize) -> Option<Vec<u8>> {
        let mut response = Message::parse(query).ok()?;
        self.ids.lock().unwrap().push(response.header.id);
        response.header.response = true;
        let name = response.asked().name.clone();
        for index in 0..self.answers {
            let ip = std::net::Ipv4Addr::new(192, 0, 2, index as u8);
            response
                .answers
                .push(Record::new(name.clone(), 60, RData::A(ip)));
        }
        let wire = response.try_encode().ok()?;
        if wire.len() <= budget {
            return Some(wire);
        }
        response.answers.clear();
        response.header.truncated = true;
        response.try_encode().ok()
    }

    fn looked_up(&self) -> bool {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        true
    }
}

fn serve_datagrams(
    socket: UdpSocket,
    mut take: impl FnMut(&UdpSocket, &mut [u8], SocketAddr) + Send + 'static,
) {
    std::thread::spawn(move || {
        let mut packet = [0; relay::MAX_ANONYMIZED];
        loop {
            if let Ok((len, peer)) = socket.recv_from(&mut packet) {
                take(&socket, &mut packet[..len], peer);
            }
        }
    });
}

fn spawn_server(answers: usize) -> TestServer {
    spawn_server_with(answers, 3_600, LookupsOverUdp::Answered)
}

fn spawn_server_with(answers: usize, seconds: u32, lookups: LookupsOverUdp) -> TestServer {
    let provider = Provider::generate(PROVIDER, seconds);
    let (tcp, udp, addr) = onetdns_core::test_sockets::tcp_udp_pair();
    let server = TestServer {
        addr,
        public_key: provider.provider_public_key(),
        udp_lookups: Arc::default(),
        tcp_lookups: Arc::default(),
        tcp_queries: Arc::new(AtomicUsize::new(0)),
        udp_queries: Arc::default(),
        ids: Arc::default(),
    };
    let handler = |lookups: &Arc<AtomicUsize>| Answers {
        answers,
        lookups: lookups.clone(),
        ids: server.ids.clone(),
    };

    let (udp_provider, udp_handler) = (provider.clone(), handler(&server.udp_lookups));
    let udp_queries = server.udp_queries.clone();
    serve_datagrams(udp, move |socket, packet, peer| {
        let largest = packet.len();
        if packet[..8] == udp_provider.client_magic {
            udp_queries.lock().unwrap().push(largest);
        } else if lookups != LookupsOverUdp::Answered {
            let mut cut = Message::parse(packet).unwrap();
            cut.header.response = true;
            cut.header.truncated = true;
            if lookups == LookupsOverUdp::CutShort {
                socket.send_to(&cut.try_encode().unwrap(), peer).unwrap();
            }
            return;
        }
        if let Some(reply) = udp_handler.reply(&udp_provider, packet, largest) {
            socket.send_to(&reply, peer).unwrap();
        }
    });
    let (tcp_queries, handler) = (server.tcp_queries.clone(), handler(&server.tcp_lookups));
    std::thread::spawn(move || {
        for mut stream in tcp.incoming().map_while(Result::ok) {
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).unwrap();
            let mut packet = vec![0u8; usize::from(u16::from_be_bytes(len))];
            stream.read_exact(&mut packet).unwrap();
            if packet[..8] == provider.client_magic {
                tcp_queries.fetch_add(1, Ordering::Relaxed);
            }
            let largest = usize::from(u16::MAX);
            if let Some(reply) = handler.reply(&provider, &mut packet, largest) {
                let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&reply);
                let _ = stream.write_all(&framed);
            }
        }
    });
    server
}

fn forwarder(upstream: Upstream) -> Forwarder {
    Forwarder::with_upstreams(vec![upstream], Duration::from_secs(30))
}

fn request() -> Message {
    let name = Name::from_str("dnscrypt.example").unwrap();
    Message::query(0x4242, name, RecordType::A)
}

fn ask(lane: &Lane) -> Result<Message, ForwardError> {
    lane.resolve(&request())
}

fn upstream(server: &TestServer) -> Upstream {
    Upstream::dnscrypt(server.addr, PROVIDER, server.public_key, None)
}

#[test]
fn a_dnscrypt_upstream_answers_under_a_verified_certificate() {
    let server = spawn_server(1);
    let lane = forwarder(upstream(&server)).on_a_lane();
    let response = ask(&lane).expect("DNSCrypt 업스트림 응답");
    assert_eq!(response.answers.len(), 1);
    ask(&lane).expect("두 번째 질의");
    assert_eq!(
        server.udp_lookups.load(Ordering::Relaxed),
        1,
        "유효한 인증서가 있는데 다시 받았습니다"
    );
}

#[test]
fn a_certificate_that_udp_does_not_bring_is_looked_up_over_tcp() {
    for lookups in [LookupsOverUdp::CutShort, LookupsOverUdp::Lost] {
        let server = spawn_server_with(1, 3_600, lookups);
        let lane = forwarder(upstream(&server)).on_a_lane();
        assert_eq!(ask(&lane).unwrap().answers.len(), 1);
        assert_eq!(server.tcp_lookups.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn a_query_carries_an_id_no_one_can_guess() {
    let server = spawn_server(1);
    let lane = forwarder(upstream(&server)).on_a_lane();
    for _ in 0..3 {
        ask(&lane).unwrap();
    }
    let ids = server.ids.lock().unwrap();
    let different: std::collections::HashSet<_> = ids.iter().collect();
    assert!(ids.len() == 3 && different.len() > 1, "{ids:?}");
}

#[test]
fn queries_with_no_certificate_wait_for_the_one_fetching_it() {
    let server = spawn_server(1);
    let forwarder = Arc::new(forwarder(upstream(&server)));
    let askers = 8;
    let start = Arc::new(Barrier::new(askers));
    let asked: Vec<_> = (0..askers)
        .map(|_| {
            let (forwarder, start) = (forwarder.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                forwarder.resolve(&request())
            })
        })
        .collect();
    for asker in asked {
        asker
            .join()
            .unwrap()
            .expect("인증서를 기다린 질의도 답을 받아야 합니다");
    }
    assert_eq!(
        server.udp_lookups.load(Ordering::Relaxed),
        1,
        "인증서가 없는 동안 들어온 질의마다 인증서를 받았습니다"
    );
}

#[test]
fn a_certificate_not_signed_by_the_stamp_key_is_refused() {
    let server = spawn_server(1);
    let genuine = forwarder(upstream(&server)).on_a_lane();
    ask(&genuine).unwrap();
    let stranger = Provider::generate(PROVIDER, 3_600).provider_public_key();
    let stranger = Upstream::dnscrypt(server.addr, PROVIDER, stranger, None);
    let refused = ask(&forwarder(stranger).succeeding(&genuine).on_a_lane()).unwrap_err();
    assert!(
        refused
            .to_string()
            .contains("No valid DNSCrypt certificate"),
        "{refused}"
    );
}

#[test]
fn a_replacing_forwarder_goes_on_with_the_certificate() {
    let server = spawn_server(1);
    let replaced = forwarder(upstream(&server)).on_a_lane();
    ask(&replaced).unwrap();
    let replacing = forwarder(upstream(&server)).succeeding(&replaced);
    ask(&replacing.on_a_lane()).unwrap();
    assert_eq!(server.udp_lookups.load(Ordering::Relaxed), 1);
}

#[test]
fn a_relayed_upstream_reaches_its_server_only_through_the_relay() {
    let server = spawn_server(1);
    let relay_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    let relayed = Arc::new(AtomicUsize::new(0));
    let (count, target) = (relayed.clone(), server.addr);
    let relay = relay::Relay::new(move |to| {
        count.fetch_add(1, Ordering::Relaxed);
        to == target
    });
    let relay = relay.unwrap();
    serve_datagrams(relay_socket, move |socket, packet, peer| {
        let forward = relay.accept(packet).expect("릴레이할 질의");
        let socket = socket.try_clone().unwrap();
        relay.send(forward, move |answer| {
            socket.send_to(answer, peer).unwrap();
        });
    });
    // The relay takes no TCP, so a certificate that UDP brings too late ends the query.
    wait_until("릴레이를 거친 응답이 없습니다", || {
        let upstream =
            Upstream::dnscrypt(server.addr, PROVIDER, server.public_key, Some(relay_addr));
        ask(&forwarder(upstream).on_a_lane()).is_ok_and(|response| response.answers.len() == 1)
    });
    let queries = server.udp_queries.lock().unwrap().len();
    let reached = server.udp_lookups.load(Ordering::Relaxed) + queries;
    assert!(
        reached >= 2 && relayed.load(Ordering::Relaxed) >= reached,
        "인증서 조회와 질의가 모두 릴레이를 거쳐야 합니다"
    );
}

#[test]
fn servers_behind_one_relay_are_counted_apart() {
    let [relay, one, other] = [1, 2, 3].map(|host| SocketAddr::from(([192, 0, 2, host], 443)));
    let key = |server| Upstream::dnscrypt(server, PROVIDER, [0; 32], Some(relay)).key();
    assert_ne!(key(one), key(other));
}

#[test]
fn a_truncated_answer_is_asked_again_over_tcp_and_grows_the_udp_query() {
    let server = spawn_server(40);
    let lane = forwarder(upstream(&server)).on_a_lane();
    for asked in 1..=2 {
        let response = ask(&lane).expect("TCP 로 다시 물은 응답");
        assert_eq!(response.answers.len(), 40);
        assert!(!response.header.truncated);
        assert_eq!(server.tcp_queries.load(Ordering::Relaxed), asked);
    }
    let sizes = [UDP_QUERY_START, UDP_QUERY_START + UDP_QUERY_STEP];
    assert_eq!(*server.udp_queries.lock().unwrap(), sizes);
}

fn directly(server: &TestServer) -> Server {
    Server::new(server.addr, None, PROVIDER.into(), server.public_key)
}

#[test]
fn a_udp_query_grows_no_further_than_a_datagram_that_does_not_fragment() {
    let server = directly(&spawn_server(1));
    let nonce = [0; CLIENT_NONCE_LEN];
    for len in [UDP_QUERY_MAX, UDP_QUERY_START] {
        server.cut_short(&Pending { nonce, len });
        assert_eq!(server.udp_query_len.load(Ordering::Relaxed), UDP_QUERY_MAX);
    }
}

#[test]
fn a_query_that_a_relay_passes_on_leaves_room_for_the_answer() {
    let addr = SocketAddr::from(([192, 0, 2, 1], 443));
    let relayed = Server::new(addr, Some(addr), PROVIDER.into(), [0; 32]);
    assert_eq!(relayed.tcp_query_len(40), relay::MAX_PACKET);
    let direct = Server::new(addr, None, PROVIDER.into(), [0; 32]);
    let lens: std::collections::HashSet<_> = (0..200).map(|_| direct.tcp_query_len(40)).collect();
    let smallest = QUERY_OVERHEAD + 41;
    assert_eq!(lens, [0, 64, 128, 192].map(|extra| smallest + extra).into());
}

#[test]
fn a_certificate_is_renewed_hourly_or_halfway_to_its_end() {
    let trust = Arc::new(TrustStore::empty());
    for (lasts, renewed_in) in [(600, 300), (36_000, 3_600)] {
        let server = spawn_server_with(1, lasts, LookupsOverUdp::Answered);
        let keeper = Keeper::new(directly(&server));
        let fetched = keeper.clone().fetch(&trust, Duration::from_secs(10));
        assert_eq!(landed(&fetched), Ok(()));
        let sealed = keeper.seal(&[0; 12], true, &trust).unwrap().unwrap();
        let renewed_in = Duration::from_secs(renewed_in);
        let left = sealed.renew_at().saturating_duration_since(Uptime::now());
        assert!(left <= renewed_in, "{left:?}");
        assert!(left > renewed_in.mul_f64(0.9), "{left:?}");
    }
}
