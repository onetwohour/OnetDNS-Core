use super::*;
use crate::transport::testing::{listen_on, listen_queries};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::{tcp_udp_pair, udp_server};
use onetdns_dnscrypt::relay;
use onetdns_proto::Message;
use std::io::Write;
use std::net::{TcpListener, TcpStream};

fn server(
    handler: &Arc<NativeServer>,
    provider: &Provider,
    relay: Option<Arc<Relay>>,
) -> Arc<Server> {
    Arc::new(Server {
        provider: provider.clone(),
        handler: handler.clone(),
        relay,
    })
}

fn listen_tcp(
    socket: TcpListener,
    handler: &Arc<NativeServer>,
    provider: &Provider,
    relay: Option<Arc<Relay>>,
) -> StreamListener {
    let service = DnscryptTcp(server(handler, provider, relay));
    listen_on(socket, service, handler.clone())
}

fn listen_udp(
    socket: UdpSocket,
    handler: &Arc<NativeServer>,
    provider: &Provider,
    relay: Option<Arc<Relay>>,
) -> StreamListener<UdpSocket> {
    let service = DnscryptUdp(server(handler, provider, relay));
    listen_queries(socket, service, handler.clone())
}

#[test]
fn the_provider_key_survives_a_restart() {
    let dir = ScratchDir::new();
    let config_path = dir.join(crate::CONFIG_FILE_NAME);
    let config_path = Some(config_path.as_path());
    let cfg = Config::default();

    let first = load_or_create_provider(&cfg, config_path, 86_400).unwrap();
    let key_path = provider_key_path(config_path).unwrap();
    let persisted = zeroize::Zeroizing::new(std::fs::read_to_string(&key_path).unwrap());
    assert_eq!(persisted.len(), 64, "개인키 파일은 정확한 32바이트 hex");

    let restored = load_or_create_provider(&cfg, config_path, 86_400).unwrap();
    assert_eq!(restored.provider_public_key(), first.provider_public_key());
}

fn relays_to(settings: &str, target: &str) -> bool {
    let cfg = Config::from_toml_str(&format!("dnscrypt_relay = true\n{settings}")).unwrap();
    let packet = relay::wrap(target.parse().unwrap(), &[0x42; 256]);
    relay(&cfg).unwrap().accept(&packet).is_some()
}

#[test]
fn the_relay_reaches_only_public_servers_on_allowed_ports() {
    assert!(
        relay(&Config::default()).is_none(),
        "기본값은 꺼져 있어야 합니다"
    );
    assert!(relays_to("", "8.8.8.8:443"));
    assert!(relays_to("", "[2606:4700::1111]:443"));
    assert!(!relays_to("", "8.8.8.8:53"), "허용하지 않은 포트");
    assert!(relays_to("dnscrypt_relay_ports = [5443]", "8.8.8.8:5443"));
    for internal in [
        "127.0.0.1:443",
        "192.168.1.5:443",
        "[::1]:443",
        "[fd00::1]:443",
    ] {
        assert!(!relays_to("", internal), "{internal}");
    }
    assert!(
        !relays_to("listen_dnscrypt = [\"8.8.4.4:443\"]", "8.8.4.4:443"),
        "자기 자신"
    );
    assert!(
        !relays_to("listen = [\"8.8.4.4:443\"]", "8.8.4.4:443"),
        "자기 Do53"
    );
    let allowed = "dnscrypt_relay_allow_targets = [\"127.0.0.0/8\", \"8.8.4.4\"]";
    assert!(relays_to(allowed, "127.0.0.1:443"));
    assert!(
        !relays_to(allowed, "127.0.0.1:53"),
        "허용 대상도 포트는 지켜야 합니다"
    );
    assert!(relays_to(
        &format!("{allowed}\nlisten_dnscrypt = [\"8.8.4.4:443\"]"),
        "8.8.4.4:443"
    ));
}

fn native_handler(acl: onetdns_security::IpAcl, upstream: SocketAddr) -> Arc<NativeServer> {
    Arc::new(crate::testing::handler_over(upstream).behind(acl))
}

#[test]
fn a_stopped_listener_answers_what_it_took_and_ends_its_renewal() {
    let provider = testing::provider();
    let open = |upstream| {
        let server = Server {
            provider: provider.clone(),
            handler: native_handler(onetdns_security::IpAcl::allow_all(), upstream),
            relay: None,
        };
        let addr = onetdns_core::test_sockets::free_addr();
        let listener = Listener::open(&ListenerSet::default(), server, addr, 1).unwrap();
        (addr, listener)
    };
    for transport in [Transport::Do53Udp, Transport::Do53Tcp] {
        let (upstream, asked, release) = crate::testing::held_upstream([192, 0, 2, 1].into());
        let (addr, mut listener) = open(upstream);
        let renewal = listener.renew_certificate().unwrap();
        let (packet, _) = testing::sealer(&provider).seal(&testing::query("slow.test"), 256);
        let _asking: Box<dyn std::any::Any> = if transport == Transport::Do53Udp {
            let udp = onetdns_core::udp::connect(addr).unwrap();
            udp.send(&packet).unwrap();
            Box::new(udp)
        } else {
            let mut tcp = TcpStream::connect(addr).unwrap();
            let length = u16::try_from(packet.len()).unwrap().to_be_bytes();
            tcp.write_all(&[&length[..], &packet].concat()).unwrap();
            Box::new(tcp)
        };
        asked.recv_timeout(crate::testing::WAIT).unwrap();
        listeners::Listener::stop_reading(&mut listener);
        assert!(!listeners::Listener::drained(&listener), "{transport:?}");
        release.send(()).unwrap();
        crate::testing::wait_until("답을 마친 리스너가 비어야 합니다", || {
            listeners::Listener::drained(&listener)
        });
        crate::testing::wait_until("갱신 작업이 끝나야 합니다", || {
            renewal.is_finished()
        });
    }
    let (_, listener) = open(([127, 0, 0, 1], 9).into());
    let renewal = listener.renew_certificate().unwrap();
    drop(listener);
    crate::testing::wait_until(
        "닫은 리스너의 갱신 작업이 끝나야 합니다",
        || renewal.is_finished(),
    );
}

fn many_answers_upstream(answers: u8) -> SocketAddr {
    udp_server(([127, 0, 0, 1], 0), move |request| {
        let address = |index| onetdns_proto::RData::A([192, 0, 2, index].into());
        let mut response = crate::testing::answer_for(request, address(0));
        for index in 1..answers {
            let mut record = response.answers[0].clone();
            record.rdata = address(index);
            response.answers.push(record);
        }
        response
    })
}

#[test]
fn a_query_through_a_relay_is_answered_by_the_listener() {
    let handler = native_handler(
        onetdns_security::IpAcl::allow_all(),
        many_answers_upstream(40),
    );
    let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86_400);
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let served = listen_udp(socket, &handler, &provider, None);
    let server_addr = served.addr();

    let cfg = Config::from_toml_str(&format!(
        "dnscrypt_relay = true\n\
         dnscrypt_relay_ports = [{}]\n\
         dnscrypt_relay_allow_targets = [\"127.0.0.0/8\"]\n",
        server_addr.port()
    ))
    .unwrap();
    let (relay_tcp, relay_udp, relay_addr) = tcp_udp_pair();
    let relay_provider = Provider::generate("2.dnscrypt-cert.relay", 86_400);
    let _relay_tcp = listen_tcp(relay_tcp, &handler, &relay_provider, relay(&cfg));
    let _relay_udp = listen_udp(relay_udp, &handler, &relay_provider, relay(&cfg));

    let client = Arc::new(onetdns_forward::Forwarder::with_upstreams(
        vec![onetdns_forward::Upstream::dnscrypt(
            server_addr,
            "2.dnscrypt-cert.onetdns",
            provider.provider_public_key(),
            Some(relay_addr),
        )],
        Duration::from_secs(3),
    ));
    let query = Message::query(
        0x5151,
        onetdns_proto::Name::from_str("many.test").unwrap(),
        onetdns_proto::RecordType::A,
    );
    let response = client.resolve(&query).expect("릴레이를 거친 응답");
    assert_eq!(response.header.id, 0x5151);
    assert!(!response.header.truncated);
    assert_eq!(response.answers.len(), 40);
}

#[test]
fn dnstap_tells_dnscrypt_over_tcp_from_udp() {
    let dir = ScratchDir::new();
    let path = dir.join("tap.fstrm");
    let handler = native_handler(
        onetdns_security::IpAcl::allow_all(),
        many_answers_upstream(40),
    );
    let mut features = (*handler.features.load()).clone();
    features.dnstap = Some(Arc::new(
        onetdns_control::DnstapWriter::create(&path, "test").unwrap(),
    ));
    handler.features.store(Arc::new(features));

    let (tcp, udp, addr) = tcp_udp_pair();
    let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86_400);
    let _tcp = listen_tcp(tcp, &handler, &provider, None);
    let _udp = listen_udp(udp, &handler, &provider, None);

    let client = Arc::new(onetdns_forward::Forwarder::with_upstreams(
        vec![onetdns_forward::Upstream::dnscrypt(
            addr,
            "2.dnscrypt-cert.onetdns",
            provider.provider_public_key(),
            None,
        )],
        Duration::from_secs(3),
    ));
    let query = Message::query(
        0x7a7a,
        onetdns_proto::Name::from_str("many.test").unwrap(),
        onetdns_proto::RecordType::A,
    );
    let response = client.resolve(&query).expect("TCP 로 다시 물은 응답");
    assert_eq!(response.answers.len(), 40);

    // A message opens with its type, the client's address family, then the protocol.
    let holds = |file: &[u8], protocol: u8| {
        file.windows(6)
            .any(|bytes| bytes == [0x08, 6, 0x10, 1, 0x18, protocol])
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let logged = loop {
        let file = std::fs::read(&path).unwrap_or_default();
        if (holds(&file, 5) && holds(&file, 6)) || std::time::Instant::now() > deadline {
            break file;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(
        holds(&logged, 5),
        "UDP 로 잘라 보낸 응답이 DNSCryptUDP 로 남지 않았습니다"
    );
    assert!(
        holds(&logged, 6),
        "TCP 로 다시 보낸 응답이 DNSCryptTCP 로 남지 않았습니다"
    );
}

fn upstream_answering_together(count: usize) -> SocketAddr {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut asked = std::collections::HashMap::new();
        while let Ok((len, from)) = socket.recv_from(&mut buf) {
            let Ok(mut answer) = Message::parse(&buf[..len]) else {
                continue;
            };
            answer.header.response = true;
            answer.additionals.clear();
            asked.insert(answer.questions[0].name.clone(), (answer, from));
            for (answer, from) in asked.values().filter(|_| asked.len() == count) {
                let _ = socket.send_to(&answer.try_encode().unwrap(), from);
            }
        }
    });
    addr
}

#[test]
fn a_slow_upstream_answer_does_not_hold_up_other_queries() {
    const CLIENTS: u16 = 8;
    let upstream = upstream_answering_together(CLIENTS.into());
    let handler = native_handler(onetdns_security::IpAcl::allow_all(), upstream);
    let provider = Provider::generate("2.dnscrypt-cert.onetdns", 86_400);
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let served = listen_udp(socket, &handler, &provider, None);
    let addr = served.addr();

    let key = provider.provider_public_key();
    let clients: Vec<_> = (0..CLIENTS)
        .map(|index| {
            std::thread::spawn(move || {
                let client = Arc::new(onetdns_forward::Forwarder::with_upstreams(
                    vec![onetdns_forward::Upstream::dnscrypt(
                        addr,
                        "2.dnscrypt-cert.onetdns",
                        key,
                        None,
                    )],
                    Duration::from_secs(5),
                ));
                let query = Message::query(
                    index,
                    onetdns_proto::Name::from_str(&format!("slow{index}.test")).unwrap(),
                    onetdns_proto::RecordType::A,
                );
                match client.resolve(&query) {
                    Ok(answer) if answer.header.rcode == 0 => None,
                    failed => Some(format!("{failed:?}")),
                }
            })
        })
        .collect();
    let failed: Vec<String> = clients
        .into_iter()
        .filter_map(|client| client.join().unwrap())
        .collect();
    assert!(
        failed.is_empty(),
        "업스트림을 기다리는 질의 {CLIENTS}개가 차례로 처리됐습니다: {failed:?}"
    );
}
