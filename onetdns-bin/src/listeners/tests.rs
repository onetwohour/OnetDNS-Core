use super::*;
use onetdns_config::Config;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::CONFIG_FILE_NAME;

/// Answers every A query with `answer`, so a reply shows which handler produced it.
pub(crate) fn upstream_answering(answer: Ipv4Addr) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let Ok(request) = onetdns_proto::Message::parse(&buf[..n]) else {
                continue;
            };
            let mut reply = onetdns_proto::Message::default();
            reply.header.id = request.header.id;
            reply.header.response = true;
            reply.header.recursion_available = true;
            reply.questions = request.questions.clone();
            if let Some(question) = request.questions.first() {
                reply.answers.push(onetdns_proto::Record::new(
                    question.name.clone(),
                    60,
                    onetdns_proto::RData::A(answer),
                ));
            }
            let _ = socket.send_to(&reply.try_encode().unwrap(), from);
        }
    });
    addr
}

fn handler_answering(answer: Ipv4Addr) -> Arc<native::NativeServer> {
    let engine = onetdns_filter::build_from_str("", "", onetdns_core::BlockResponse::NxDomain);
    Arc::new(native::NativeServer::new(
        Arc::new(onetdns_filter::SharedFilter::from_pointee(engine)),
        Arc::new(onetdns_security::IpAcl::allow_all()),
        vec![],
        Arc::new(native::NativeBackend::Forward(
            onetdns_forward::Forwarder::new(
                vec![upstream_answering(answer)],
                Duration::from_secs(2),
            ),
        )),
        60,
    ))
}

pub(crate) fn query(id: u16, name: &str) -> Vec<u8> {
    onetdns_proto::Message::query(
        id,
        onetdns_proto::Name::from_str(name).unwrap(),
        onetdns_proto::RecordType::A,
    )
    .try_encode()
    .unwrap()
}

fn answered_address(wire: &[u8], id: u16) -> Option<Ipv4Addr> {
    let reply = onetdns_proto::Message::parse(wire).ok()?;
    if reply.header.id != id {
        return None;
    }
    reply.answers.iter().find_map(|record| match record.rdata {
        onetdns_proto::RData::A(addr) => Some(addr),
        _ => None,
    })
}

pub(crate) fn ask_udp(server: SocketAddr, id: u16, name: &str) -> Option<Ipv4Addr> {
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.send_to(&query(id, name), server).ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = client.recv_from(&mut buf).ok()?;
    answered_address(&buf[..n], id)
}

pub(crate) fn ask_tcp(server: SocketAddr, id: u16, name: &str) -> Option<Ipv4Addr> {
    let mut stream = TcpStream::connect_timeout(&server, Duration::from_secs(5)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let wire = query(id, name);
    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    stream.write_all(&framed).ok()?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).ok()?;
    let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
    stream.read_exact(&mut reply).ok()?;
    answered_address(&reply, id)
}

struct Generation {
    set: ListenerSet,
    handler: Arc<native::NativeServer>,
    shutdown: Arc<AtomicBool>,
}

impl Generation {
    fn new(answer: Ipv4Addr) -> Self {
        Self {
            set: ListenerSet::default(),
            handler: handler_answering(answer),
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    fn open(&self, cfg: &Config, pool: SocketPool) {
        self.set.adopt(pool);
        reconcile_listeners(
            cfg,
            &self.set,
            &self.handler,
            &Arc::new(Mutex::new(None)),
            &self.shutdown,
            &Arc::new(Mutex::new(Vec::new())),
            None,
            &crate::odoh::TargetLookup::fixed(cfg.clone()),
        )
        .expect("수신 주소 열기");
        self.set.drop_unclaimed();
    }

    fn close(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.set.close_all();
    }
}

#[test]
/// Queries keep being answered while the listeners of one handler give their sockets to the
/// next: on Unix the next starts reading before the first stops, on Windows after, and either
/// way a query waiting on the socket is answered by whoever reads it next.
fn listeners_hand_their_sockets_over_without_dropping_queries() {
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = udp.local_addr().unwrap();
    let Ok(tcp) = TcpListener::bind(addr) else {
        return;
    };
    let mut first_pool = SocketPool::default();
    first_pool.put(SocketRole::Do53, addr, ListeningSocket::Udp(udp));
    first_pool.put(SocketRole::Do53, addr, ListeningSocket::Tcp(tcp));
    let cfg = Config {
        listen: vec![addr],
        workers: 2,
        ..Config::default()
    };

    let old_answer = Ipv4Addr::new(192, 0, 2, 1);
    let new_answer = Ipv4Addr::new(192, 0, 2, 2);
    let old = Generation::new(old_answer);
    old.open(&cfg, first_pool);

    let stop = Arc::new(AtomicBool::new(false));
    let failed_udp = Arc::new(AtomicUsize::new(0));
    let failed_tcp = Arc::new(AtomicUsize::new(0));
    let by_new = Arc::new(AtomicUsize::new(0));
    let clients: Vec<_> = (0..4u16)
        .map(|client| {
            let (stop, by_new) = (stop.clone(), by_new.clone());
            let (failed_udp, failed_tcp) = (failed_udp.clone(), failed_tcp.clone());
            std::thread::spawn(move || {
                let mut sent = 0u16;
                while !stop.load(Ordering::Acquire) {
                    sent = sent.wrapping_add(1);
                    let id = client * 10_000 + sent % 10_000;
                    let name = format!("q{id}.handover.test");
                    let over_udp = sent % 2 == 0;
                    let answer = if over_udp {
                        ask_udp(addr, id, &name)
                    } else {
                        ask_tcp(addr, id, &name)
                    };
                    match answer {
                        Some(answer) if answer == new_answer => {
                            by_new.fetch_add(1, Ordering::Relaxed);
                        }
                        Some(_) => {}
                        None if over_udp => {
                            failed_udp.fetch_add(1, Ordering::Relaxed);
                        }
                        None => {
                            failed_tcp.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })
        })
        .collect();

    std::thread::sleep(Duration::from_millis(300));
    let handed = old.set.export().expect("소켓 복제");
    let new = Generation::new(new_answer);
    if cfg!(windows) {
        old.set.stop_reading();
        // Nobody reads meanwhile; queries sent now must wait on the socket, not be refused.
        std::thread::sleep(Duration::from_millis(200));
        new.open(&cfg, handed);
    } else {
        new.open(&cfg, handed);
    }
    old.close();
    std::thread::sleep(Duration::from_millis(500));
    stop.store(true, Ordering::Release);
    for client in clients {
        client.join().unwrap();
    }
    new.close();

    let failed = (
        failed_udp.load(Ordering::Relaxed),
        failed_tcp.load(Ordering::Relaxed),
    );
    assert_eq!(
        failed,
        (0, 0),
        "넘기는 동안 답을 받지 못한 질의가 있습니다 (UDP, TCP)"
    );
    assert!(
        by_new.load(Ordering::Relaxed) > 0,
        "넘겨받은 쪽이 답하지 않았습니다"
    );
}

#[test]
/// When another service holds the port, the error alone points at the config, especially for a
/// wildcard address that is blocked while every specific address is free. The message must name
/// a command to find the holder and mention binding a specific address instead.
fn an_occupied_listen_address_says_how_to_find_what_holds_it() {
    let busy = std::io::Error::new(std::io::ErrorKind::AddrInUse, "이미 쓰는 중");
    let wildcard = listener_open_error("일반 DNS", "0.0.0.0:53".parse().unwrap(), &busy);
    assert!(
        wildcard.contains(":53"),
        "찾는 명령에 포트가 들어가야 합니다: {wildcard}"
    );
    assert!(
        wildcard.contains("wildcard"),
        "와일드카드에는 우회 방법을 알려야 합니다: {wildcard}"
    );

    let specific = listener_open_error("DoT", "127.0.0.1:853".parse().unwrap(), &busy);
    assert!(
        specific.contains(":853"),
        "찾는 명령에 포트가 들어가야 합니다: {specific}"
    );
    assert!(
        !specific.contains("wildcard"),
        "이미 구체 주소인데 우회하라고 하면 안 됩니다: {specific}"
    );

    let other = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "권한 없음");
    let denied = listener_open_error("일반 DNS", "0.0.0.0:53".parse().unwrap(), &other);
    assert!(
        !denied.contains("netstat") && !denied.contains("ss -lnup"),
        "점유 문제가 아닐 때 엉뚱한 명령을 알리면 안 됩니다: {denied}"
    );
}

#[test]
fn an_address_this_machine_lacks_points_to_the_wildcard() {
    // 192.0.2.1 is reserved for documentation, so no machine running the tests has it.
    let addr: SocketAddr = "192.0.2.1:5443".parse().unwrap();
    let error = UdpSocket::bind(addr).expect_err("문서용 주소에 바인드됐습니다");
    assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
    let text = listener_open_error("DNSCrypt", addr, &error);
    assert!(
        text.contains("listen on 0.0.0.0"),
        "수신할 주소를 알려야 합니다: {text}"
    );
}

#[test]
fn replacing_the_certificate_file_swaps_the_live_certificate() {
    let dir = std::env::temp_dir().join(format!(
        "onetdns-tls-refresh-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("시험용 디렉터리");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let write = |host: &str| {
        let (cert, key) =
            onetdns_transport::generate_self_signed_pem(host).expect("자체 서명 인증서");
        std::fs::write(&cert_path, cert).expect("인증서 저장");
        std::fs::write(&key_path, key).expect("개인키 저장");
    };
    write("first.test");

    let cfg = Config {
        tls_cert: Some(cert_path.clone()),
        tls_key: Some(key_path.clone()),
        ..Config::default()
    };
    let slots = TlsSlots::from_config(&cfg, None, TicketKeys::default()).expect("슬롯 생성");
    let before = slots.dot.load().cert_chain.clone();

    assert!(
        slots
            .refresh_certificate_files(&cfg)
            .expect("같은 파일 재확인")
            .is_empty(),
        "내용이 그대로인데 인증서를 갈았습니다"
    );

    write("second.test");
    assert_eq!(
        slots
            .refresh_certificate_files(&cfg)
            .expect("바뀐 파일 재확인"),
        vec!["tls_cert"],
        "갱신된 인증서를 읽지 못했습니다"
    );
    let after = slots.dot.load().cert_chain.clone();
    assert_ne!(before, after, "수신 주소가 이전 인증서를 계속 내밉니다");
    for other in [&slots.doh, &slots.doq, &slots.doh3] {
        assert_eq!(
            other.load().cert_chain,
            after,
            "전송 하나만 새 인증서로 갈렸습니다"
        );
    }

    // The client CA bundle is also replaced under the same path.
    let ca_path = dir.join("ca.pem");
    let (first_ca, _) =
        onetdns_transport::generate_self_signed_pem("ca-one.test").expect("CA 하나");
    std::fs::write(&ca_path, first_ca).expect("CA 저장");
    let mtls = Config {
        tls_client_ca: Some(ca_path.clone()),
        ..cfg.clone()
    };
    let mtls_slots =
        TlsSlots::from_config(&mtls, None, TicketKeys::default()).expect("mTLS 슬롯 생성");
    assert!(
        mtls_slots
            .refresh_certificate_files(&mtls)
            .expect("같은 CA 재확인")
            .is_empty(),
        "CA 번들이 그대로인데 교체했습니다"
    );
    let (second_ca, _) = onetdns_transport::generate_self_signed_pem("ca-two.test").expect("CA 둘");
    std::fs::write(&ca_path, second_ca).expect("CA 교체");
    assert_eq!(
        mtls_slots
            .refresh_certificate_files(&mtls)
            .expect("바뀐 CA 재확인"),
        vec!["tls_client_ca"],
        "갱신된 mTLS CA 번들을 읽지 못했습니다"
    );

    let self_signed = Config {
        tls_self_signed_host: Some("localhost".to_string()),
        ..cfg.clone()
    };
    assert!(
        slots
            .refresh_certificate_files(&self_signed)
            .expect("자체 서명 확인")
            .is_empty(),
        "자체 서명으로 도는 동안에는 파일이 근거가 아닙니다"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The resolver public key and client magic in the certificate served at `addr`.
pub(crate) fn dnscrypt_resolver_key(addr: SocketAddr, provider_name: &str) -> Vec<u8> {
    let mut question = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in provider_name.split('.') {
        question.push(label.len() as u8);
        question.extend_from_slice(label.as_bytes());
    }
    question.extend_from_slice(&[0, 0, 16, 0, 1]);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.send_to(&question, addr).unwrap();
    let mut reply = [0u8; 4096];
    let (n, _) = client.recv_from(&mut reply).expect("no certificate");
    // The answer repeats the question, then a name pointer, type, class, TTL, length and the
    // string length come before the certificate; its signed part starts 72 bytes in.
    let signed = question.len() + 13 + 72;
    assert!(n >= signed + 40, "the certificate is cut short");
    reply[signed..signed + 40].to_vec()
}

#[test]
/// Reopened from the sockets it exported, after a handoff or when one fails, a DNSCrypt address
/// answers with the same resolver key, so clients holding its certificate keep working.
fn a_dnscrypt_address_keeps_its_resolver_key_when_reopened_from_its_export() {
    let dir = std::env::temp_dir().join(format!(
        "onetdns-dnscrypt-handover-{}-{}",
        std::process::id(),
        onetdns_core::unix_now()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let config_path = Some(dir.join(CONFIG_FILE_NAME));
    let addr = crate::testing::tcp_udp_test_listeners().2;
    let cfg = Config {
        listen_dnscrypt: vec![addr],
        ..Config::default()
    };
    let open = |generation: &Generation| {
        reconcile_dnscrypt(
            &cfg,
            &generation.set,
            &generation.handler,
            &config_path,
            &Arc::new(Mutex::new(Vec::new())),
            &Arc::new(Mutex::new(Vec::new())),
            &Arc::new(Mutex::new(None)),
        )
        .expect("could not open the DNSCrypt address");
    };

    let old = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    open(&old);
    let served = dnscrypt_resolver_key(addr, &cfg.dnscrypt_provider_name);
    let pool = old.set.export().unwrap();
    old.close();

    let new = Generation::new(Ipv4Addr::new(192, 0, 2, 2));
    new.set.adopt(pool);
    open(&new);
    assert_eq!(
        dnscrypt_resolver_key(addr, &cfg.dnscrypt_provider_name),
        served
    );
    new.close();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dnscrypt_provider_identity_survives_reload() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "onetdns-dnscrypt-identity-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let config_path = Some(dir.join(CONFIG_FILE_NAME));
    let cfg = Config::default();

    let first = load_or_create_dnscrypt_provider(&cfg, &config_path, 86_400).unwrap();
    let public_key = first.provider_public_key();
    let key_path = dnscrypt_provider_key_path(&config_path).unwrap();
    let persisted = zeroize::Zeroizing::new(std::fs::read_to_string(&key_path).unwrap());
    assert_eq!(persisted.len(), 64, "개인키 파일은 정확한 32바이트 hex");

    let restored = load_or_create_dnscrypt_provider(&cfg, &config_path, 86_400).unwrap();
    assert_eq!(restored.provider_public_key(), public_key);

    std::fs::remove_file(key_path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
/// Clients cache the target's config, so the key survives a restart, and a damaged key file
/// stops the listener instead of quietly becoming a new key.
fn odoh_target_key_survives_reload_and_is_never_replaced() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "onetdns-odoh-target-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let config_path = dir.join(CONFIG_FILE_NAME);

    let Err(no_path) = load_or_create_odoh_target(None) else {
        panic!("a key with nowhere to persist must not be used");
    };
    assert!(no_path.contains("no configuration file path"), "{no_path}");

    let first = load_or_create_odoh_target(Some(&config_path)).unwrap();
    let key_path = dir.join("odoh-target.key");
    let persisted = Zeroizing::new(std::fs::read_to_string(&key_path).unwrap());
    assert_eq!(persisted.len(), 64);
    let restored = load_or_create_odoh_target(Some(&config_path)).unwrap();
    assert_eq!(restored.public_key(), first.public_key());

    std::fs::write(&key_path, "not hex").unwrap();
    let Err(corrupt) = load_or_create_odoh_target(Some(&config_path)) else {
        panic!("a corrupt key file must not be replaced");
    };
    assert!(corrupt.contains("corrupted"), "{corrupt}");
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "not hex");

    std::fs::remove_file(key_path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
/// The gateway key has its own file, so replacing it leaves the ODoH target key alone.
fn ohttp_gateway_key_survives_reload_and_is_never_replaced() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "onetdns-ohttp-gateway-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let config_path = dir.join(CONFIG_FILE_NAME);

    let Err(no_path) = load_or_create_ohttp_gateway(None) else {
        panic!("a key with nowhere to persist must not be used");
    };
    assert!(no_path.contains("Oblivious HTTP gateway"), "{no_path}");

    let first = load_or_create_ohttp_gateway(Some(&config_path)).unwrap();
    let key_path = dir.join("ohttp-gateway.key");
    assert_eq!(std::fs::read_to_string(&key_path).unwrap().len(), 64);
    let restored = load_or_create_ohttp_gateway(Some(&config_path)).unwrap();
    assert_eq!(restored.public_key(), first.public_key());
    let target = load_or_create_odoh_target(Some(&config_path)).unwrap();
    assert_ne!(target.public_key(), first.public_key());

    std::fs::write(&key_path, "not hex").unwrap();
    let Err(corrupt) = load_or_create_ohttp_gateway(Some(&config_path)) else {
        panic!("a corrupt key file must not be replaced");
    };
    assert!(corrupt.contains("corrupted"), "{corrupt}");
    assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "not hex");

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn quic_reset_key_follows_the_private_key() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "onetdns-quic-reset-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let kept = dir.join("self-signed.pem");
    let cfg = Config {
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let token = |file: Option<&std::path::Path>| {
        TlsSlots::from_config(&cfg, file, TicketKeys::default())
            .unwrap()
            .quic_reset
            .token(b"SERVERID")
    };

    let first = token(Some(&kept));
    assert_eq!(token(Some(&kept)), first, "a restart with the same key");
    assert_ne!(token(None), first, "a new private key");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
/// The target key is read before the DoH listener it changes closes, so a damaged key file
/// fails the reload and leaves plain DoH up.
fn a_bad_odoh_key_on_reload_keeps_the_doh_listener() {
    bad_key_on_reload_keeps_the_doh_listener("odoh-target.key", |cfg| Config {
        odoh_target: true,
        ..cfg
    });
}

#[test]
fn a_bad_ohttp_key_on_reload_keeps_the_doh_listener() {
    bad_key_on_reload_keeps_the_doh_listener("ohttp-gateway.key", |cfg| Config {
        ohttp_gateway: true,
        ..cfg
    });
}

fn bad_key_on_reload_keeps_the_doh_listener(key_file: &str, enable: fn(Config) -> Config) {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "onetdns-oblivious-reload-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir(&dir).unwrap();
    let config_path = dir.join(CONFIG_FILE_NAME);
    let addr = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let plain = Config {
        listen: vec![],
        listen_doh: vec![addr],
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    let tls = Arc::new(Mutex::new(None));
    let reconcile = |cfg: &Config| {
        reconcile_listeners(
            cfg,
            &generation.set,
            &generation.handler,
            &tls,
            &generation.shutdown,
            &Arc::new(Mutex::new(Vec::new())),
            Some(&config_path),
            &crate::odoh::TargetLookup::fixed(cfg.clone()),
        )
    };
    reconcile(&plain).expect("DoH 리스너 열기");

    std::fs::write(dir.join(key_file), "not hex").unwrap();
    let error = reconcile(&enable(plain.clone())).expect_err("깨진 키 파일로 켜면 안 됩니다");
    assert!(error.contains("corrupted"), "{error}");
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok(),
        "키를 읽기 전에 기존 DoH 리스너를 닫았습니다"
    );

    generation.close();
    let _ = std::fs::remove_dir_all(dir);
}
