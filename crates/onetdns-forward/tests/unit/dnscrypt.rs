use super::*;
use crate::forwarder::Forwarder;
use crate::upstream::{Transport, Upstream};
use onetdns_dnscrypt::server::{Handler, Local};
use onetdns_dnscrypt::Provider;
use onetdns_proto::Record;
use std::net::{TcpListener, UdpSocket};
use std::sync::Barrier;
use std::time::Duration;

const PROVIDER: &str = "2.dnscrypt-cert.test";

struct TestServer {
    addr: SocketAddr,
    public_key: [u8; 32],
    cert_lookups: Arc<AtomicUsize>,
    tcp_queries: Arc<AtomicUsize>,
    refuse_certificates: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// TCP first: Windows reserves ranges of TCP ports that UDP may still be given. A port UDP
/// cannot take stays held, so the next try gets another.
fn bind_udp_and_tcp() -> (UdpSocket, TcpListener) {
    let mut taken = Vec::new();
    for _ in 0..512 {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        match onetdns_core::udp::bind(tcp.local_addr().unwrap()) {
            Ok(udp) => return (udp, tcp),
            Err(_) => taken.push(tcp),
        }
    }
    panic!("UDP 와 TCP 가 함께 비어 있는 포트를 찾지 못했습니다");
}

/// Answers A queries with `answers` addresses, truncating what does not fit the budget, and
/// counts certificate lookups.
struct Answers {
    answers: usize,
    lookups: Arc<AtomicUsize>,
    refuse: Arc<AtomicBool>,
}

impl Handler for Answers {
    fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
        Local::Resolve
    }

    fn resolve(&self, query: &[u8], _src: SocketAddr, budget: usize) -> Option<Vec<u8>> {
        let mut response = Message::parse(query).ok()?;
        response.header.response = true;
        let name = response.questions[0].name.clone();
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

    fn allowed(&self, _src: SocketAddr) -> bool {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        !self.refuse.load(Ordering::Relaxed)
    }

    fn drops(&self, _src: SocketAddr) -> bool {
        false
    }
}

/// A DNSCrypt server on one loopback port, UDP and TCP, answering A queries with `answers`
/// addresses and truncating what does not fit the UDP budget.
fn spawn_server(answers: usize) -> TestServer {
    let provider = Provider::generate(PROVIDER, 3_600);
    let (udp, tcp) = bind_udp_and_tcp();
    let addr = udp.local_addr().unwrap();
    tcp.set_nonblocking(true).unwrap();
    let server = TestServer {
        addr,
        public_key: provider.provider_public_key(),
        cert_lookups: Arc::new(AtomicUsize::new(0)),
        tcp_queries: Arc::new(AtomicUsize::new(0)),
        refuse_certificates: Arc::new(AtomicBool::new(false)),
        stop: Arc::new(AtomicBool::new(false)),
    };
    let handler = Arc::new(Answers {
        answers,
        lookups: server.cert_lookups.clone(),
        refuse: server.refuse_certificates.clone(),
    });

    let (udp_provider, udp_handler, stop) =
        (provider.clone(), handler.clone(), server.stop.clone());
    std::thread::spawn(move || {
        onetdns_dnscrypt::server::serve(udp_provider, udp, udp_handler, None, 2, &stop, || {})
    });
    let (tcp_queries, stop) = (server.tcp_queries.clone(), server.stop.clone());
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            let Ok((mut stream, peer)) = tcp.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).unwrap();
            let mut packet = vec![0u8; usize::from(u16::from_be_bytes(len))];
            stream.read_exact(&mut packet).unwrap();
            if packet[..8] == provider.client_magic {
                tcp_queries.fetch_add(1, Ordering::Relaxed);
            }
            let reply =
                onetdns_dnscrypt::server::respond(&provider, &packet, peer, handler.as_ref());
            if let Some(reply) = reply {
                let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&reply);
                let _ = stream.write_all(&framed);
            }
        }
    });
    server
}

fn forwarder(upstream: Upstream) -> Forwarder {
    Forwarder::with_upstreams(vec![upstream], Duration::from_secs(2))
}

fn ask(forwarder: &Forwarder) -> Result<Message, ForwardError> {
    let name = Name::from_str("dnscrypt.example").unwrap();
    forwarder.resolve(&Message::query(0x4242, name, RecordType::A))
}

fn upstream(server: &TestServer) -> Upstream {
    Upstream::dnscrypt(server.addr, PROVIDER, server.public_key, None)
}

fn state_of(upstream: &Upstream) -> Arc<State> {
    match &upstream.transport {
        Transport::Dnscrypt { state, .. } => state.0.clone(),
        other => panic!("DNSCrypt 업스트림이 아닙니다: {other:?}"),
    }
}

#[test]
fn a_dnscrypt_upstream_answers_under_a_verified_certificate() {
    let server = spawn_server(1);
    let forwarder = forwarder(upstream(&server));
    let response = ask(&forwarder).expect("DNSCrypt 업스트림 응답");
    assert_eq!(response.header.id, 0x4242);
    assert_eq!(response.answers.len(), 1);
    ask(&forwarder).expect("두 번째 질의");
    assert_eq!(
        server.cert_lookups.load(Ordering::Relaxed),
        1,
        "유효한 인증서가 있는데 다시 받았습니다"
    );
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
                ask(&forwarder)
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
        server.cert_lookups.load(Ordering::Relaxed),
        1,
        "인증서가 없는 동안 들어온 질의마다 인증서를 받았습니다"
    );
}

#[test]
fn a_certificate_not_signed_by_the_stamp_key_is_refused() {
    let server = spawn_server(1);
    let stranger = Provider::generate(PROVIDER, 3_600).provider_public_key();
    let refused = ask(&forwarder(Upstream::dnscrypt(
        server.addr,
        PROVIDER,
        stranger,
        None,
    )));
    assert!(
        refused.is_err(),
        "스탬프 키가 서명하지 않은 인증서를 믿었습니다"
    );
}

/// A listener that answers nothing of its own and relays for anyone.
struct RelayOnly;

impl Handler for RelayOnly {
    fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
        Local::Drop
    }

    fn resolve(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Option<Vec<u8>> {
        None
    }

    fn allowed(&self, _src: SocketAddr) -> bool {
        true
    }

    fn drops(&self, _src: SocketAddr) -> bool {
        false
    }
}

#[test]
/// The relay counts what it passes on; the certificate lookup and the query must both be there.
fn a_relayed_upstream_reaches_its_server_only_through_the_relay() {
    let server = spawn_server(1);
    let relay_socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    let relayed = Arc::new(AtomicUsize::new(0));
    let (count, target, stop) = (relayed.clone(), server.addr, server.stop.clone());
    std::thread::spawn(move || {
        onetdns_dnscrypt::server::serve(
            Provider::generate("2.dnscrypt-cert.relay", 3_600),
            relay_socket,
            Arc::new(RelayOnly),
            Some(Arc::new(
                relay::Relay::new(move |to| {
                    count.fetch_add(1, Ordering::Relaxed);
                    to == target
                })
                .unwrap(),
            )),
            2,
            &stop,
            || {},
        )
    });
    let relayed_upstream =
        Upstream::dnscrypt(server.addr, PROVIDER, server.public_key, Some(relay_addr));
    let response = ask(&forwarder(relayed_upstream)).expect("릴레이를 거친 응답");
    assert_eq!(response.answers.len(), 1);
    assert_eq!(
        relayed.load(Ordering::Relaxed),
        2,
        "인증서 조회와 질의가 모두 릴레이를 거쳐야 합니다"
    );
}

#[test]
fn a_truncated_answer_is_asked_again_over_tcp_and_grows_the_udp_query() {
    let server = spawn_server(40);
    let upstream = upstream(&server);
    let response = ask(&forwarder(upstream.clone())).expect("TCP 로 다시 물은 응답");
    assert_eq!(response.answers.len(), 40);
    assert!(!response.header.truncated);
    assert_eq!(server.tcp_queries.load(Ordering::Relaxed), 1);
    assert_eq!(
        state_of(&upstream).udp_query_len(),
        UDP_QUERY_START + UDP_QUERY_STEP
    );
}

#[test]
/// A refresh that fails keeps the certificate in hand while it is valid, and is not tried
/// again on the very next query.
fn a_certificate_due_for_refresh_is_fetched_again_and_kept_when_that_fails() {
    let server = spawn_server(1);
    let upstream = upstream(&server);
    let forwarder = forwarder(upstream.clone());
    ask(&forwarder).unwrap();
    let state = state_of(&upstream);
    let due = || {
        let active = state.active.get().unwrap().load();
        active.refresh_at.store(0, Ordering::Relaxed);
    };
    due();
    ask(&forwarder).unwrap();
    assert_eq!(server.cert_lookups.load(Ordering::Relaxed), 2, "갱신");

    due();
    server.refuse_certificates.store(true, Ordering::Relaxed);
    ask(&forwarder).expect("갱신에 실패해도 유효한 인증서로 답해야 합니다");
    let after_failure = server.cert_lookups.load(Ordering::Relaxed);
    ask(&forwarder).unwrap();
    assert_eq!(
        server.cert_lookups.load(Ordering::Relaxed),
        after_failure,
        "실패한 갱신을 질의마다 다시 시도했습니다"
    );
}

#[test]
fn a_failed_refresh_is_tried_again_halfway_to_the_end() {
    let now = 1_000_000;
    assert_eq!(
        next_refresh(now, now + 10 * CERT_REFRESH_SECS),
        now + CERT_REFRESH_SECS
    );
    assert_eq!(next_refresh(now, now + 600), now + 300);
    assert_eq!(next_refresh(now, now), now);
    assert_eq!(next_refresh(now, now - 1), now);
}
