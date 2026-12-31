use super::testing::memory_per_connection;
use super::*;
use onetdns_config::Config;
use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_core::tcp::DRAIN_IDLE;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::{free_addr, tcp_udp_pair};
use onetdns_core::IpNet;
use onetdns_tls::SelfSigned;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};

use crate::generation::handoff::ListeningSocket;
use crate::testing::{ask_tcp, dnscrypt_resolver_key, handler_answering, query, QueryLoad};
#[cfg(target_os = "linux")]
use crate::testing::{in_child, run_alone};
use crate::CONFIG_FILE_NAME;

struct Generation {
    set: ListenerSet,
    handler: Arc<native::NativeServer>,
}

impl Generation {
    fn new(answer: Ipv4Addr) -> Self {
        Self {
            set: ListenerSet::default(),
            handler: Arc::new(handler_answering(answer)),
        }
    }

    fn open(&self, cfg: &Config, pool: SocketPool) {
        self.set.adopt(pool);
        reconcile_listeners(
            cfg,
            &self.set,
            &self.handler,
            &Arc::new(Mutex::new(None)),
            &Arc::new(Mutex::new(Vec::new())),
            None,
        )
        .expect("수신 주소 열기");
        self.set.drop_unclaimed();
    }

    fn close(&self) {
        self.set.close_all();
    }
}

fn answered_connection(addr: SocketAddr, prefix: &[u8]) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    answered(stream, prefix)
}

fn answered(mut stream: TcpStream, prefix: &[u8]) -> TcpStream {
    let query = query(1, "open.test");
    let length = (query.len() as u16).to_be_bytes();
    stream
        .write_all(&[prefix, &length, &query].concat())
        .unwrap();
    let mut length = [0; 2];
    stream.read_exact(&mut length).expect("답하지 않았습니다");
    let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer).unwrap();
    stream
}

#[test]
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
    let mut load = QueryLoad::start(addr, [old_answer, new_answer]);

    std::thread::sleep(Duration::from_millis(300));
    let exporting = load.elapsed();
    let handed = old.set.export().expect("소켓 복제");
    let new = Generation::new(new_answer);
    if cfg!(windows) {
        old.set.stop_reading();
        std::thread::sleep(Duration::from_millis(200));
    }
    let opening = load.elapsed();
    new.open(&cfg, handed);
    let closing = load.elapsed();
    old.close();
    let closed = load.elapsed();
    std::thread::sleep(Duration::from_millis(500));
    let unanswered = load.finish();
    new.close();

    assert!(
        unanswered.only_refused(),
        "넘기는 동안 답을 받지 못한 질의가 있습니다: {unanswered}\n\
         부하 시작 후 소켓 복제 {exporting:?}, 새 쪽 열기 {opening:?}, \
         옛 쪽 닫기 {closing:?}~{closed:?}"
    );
    assert!(
        load.answered(new_answer) > 0,
        "넘겨받은 쪽이 답하지 않았습니다"
    );
}

#[test]
fn stopping_many_listeners_waits_about_as_long_as_one() {
    let mut pool = SocketPool::default();
    let mut listen = Vec::new();
    for _ in 0..16 {
        let (tcp, udp, addr) = tcp_udp_pair();
        pool.put(SocketRole::Do53, addr, ListeningSocket::Udp(udp));
        pool.put(SocketRole::Do53, addr, ListeningSocket::Tcp(tcp));
        listen.push(addr);
    }
    let cfg = Config {
        listen,
        workers: 2,
        ..Config::default()
    };
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    generation.open(&cfg, pool);

    let stopping = std::time::Instant::now();
    generation.set.stop_reading();
    let stopped = stopping.elapsed();
    generation.close();
    assert!(
        stopped < std::time::Duration::from_secs(1),
        "수신 주소 16개를 멈추는 데 하나를 멈출 때만큼만 걸려야 합니다: {stopped:?}"
    );
}

#[test]
fn stopped_listeners_are_drained_once_their_connections_close() {
    let udp = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = udp.local_addr().unwrap();
    let Ok(tcp) = TcpListener::bind(addr) else {
        return;
    };
    let mut pool = SocketPool::default();
    pool.put(SocketRole::Do53, addr, ListeningSocket::Udp(udp));
    pool.put(SocketRole::Do53, addr, ListeningSocket::Tcp(tcp));
    let cfg = Config {
        listen: vec![addr],
        workers: 2,
        ..Config::default()
    };
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    generation.open(&cfg, pool);

    let mut stream = answered_connection(addr, b"");
    stream.write_all(&[0]).unwrap();

    generation.set.stop_reading();
    assert!(
        !generation.set.drained(),
        "수락한 연결이 열려 있는 동안에는 다 비웠다고 알리지 않아야 합니다"
    );
    drop(stream);
    crate::testing::wait_until(
        "수락한 연결이 닫히면 다 비웠다고 알려야 합니다",
        || generation.set.drained(),
    );
    generation.close();
}

#[test]
fn the_connection_loops_follow_the_workers_and_end_with_tcp() {
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    let loops = || {
        let streams = generation.set.streams.lock_recover();
        streams.as_ref().map(|(loops, _)| *loops)
    };
    let mut cfg = Config {
        listen: vec![free_addr()],
        ..Config::default()
    };
    for (workers, do_tcp) in [(1, true), (2, true), (2, false), (1, true)] {
        (cfg.workers, cfg.do_tcp) = (workers, do_tcp);
        generation.open(&cfg, SocketPool::default());
        assert_eq!(
            loops(),
            do_tcp.then_some(workers),
            "workers {workers}, TCP {do_tcp}"
        );
        assert_eq!(TcpStream::connect(cfg.listen[0]).is_ok(), do_tcp);
    }
    cfg.do_tcp = false;
    cfg.tls_self_signed_host = Some("dns.test".into());
    let quic: [fn(&mut Config) -> &mut Vec<SocketAddr>; 2] =
        [|cfg| &mut cfg.listen_doq, |cfg| &mut cfg.listen_doh3];
    for addresses in quic {
        *addresses(&mut cfg) = vec![free_addr()];
        generation.open(&cfg, SocketPool::default());
        assert_eq!(loops(), Some(1));
        addresses(&mut cfg).clear();
        generation.open(&cfg, SocketPool::default());
        assert_eq!(loops(), None);
    }
    generation.close();
    assert_eq!(loops(), None);
}

#[test]
fn quic_listeners_hand_their_sockets_over_and_follow_the_doh_path() {
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    let [doq, doh3] = [(); 2].map(|()| free_addr());
    let mut cfg = Config {
        listen: vec![],
        listen_doq: vec![doq],
        listen_doh3: vec![doh3],
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let keys = || {
        let sets = [&generation.set.doq, &generation.set.doh3];
        sets.map(|listeners| listeners.lock_recover()[0].0.clone())
    };
    generation.open(&cfg, SocketPool::default());
    let before = keys();
    cfg.doh_path = "/other".into();
    generation.open(&cfg, SocketPool::default());
    let after = keys();
    assert_eq!(before[0], after[0]);
    assert_ne!(before[1], after[1], "옛 경로로 계속 답합니다");

    let mut pool = generation.set.export().unwrap();
    for (role, addr) in [(SocketRole::Doq, doq), (SocketRole::Doh3, doh3)] {
        assert!(!pool.take_udp(role, addr).is_empty(), "{addr}");
    }
    generation.close();
}

#[test]
fn a_plain_connection_fits_its_place_after_a_query() {
    let service = onetdns_runtime::stream::PlainDns::new(None);
    let bytes = memory_per_connection(service, |stream| answered(stream, b""));
    assert!(bytes <= CONNECTION_BYTES, "{bytes}바이트");
}

#[test]
fn a_proxied_port_answers_only_behind_a_proxy_header() {
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    let addr = free_addr();
    let cfg = Config {
        listen: vec![addr],
        proxy_protocol_ports: vec![addr.port()],
        proxy_protocol_trusted: vec![IpNet::host(addr.ip())],
        ..Config::default()
    };
    generation.open(&cfg, SocketPool::default());
    assert!(ask_tcp(addr, 1, "bare.test").is_err());
    answered_connection(addr, b"PROXY TCP4 127.0.0.1 127.0.0.1 1111 53\r\n");
    generation.close();
}

#[test]
fn each_protocol_holds_the_loops_until_its_connections_have_closed() {
    let dir = ScratchDir::new();
    let config_path = Some(dir.join(CONFIG_FILE_NAME));
    let addr = free_addr();
    let none = Config {
        listen: vec![],
        do_udp: false,
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let configs = [
        Config {
            listen: vec![addr],
            ..none.clone()
        },
        Config {
            listen_dot: vec![addr],
            ..none.clone()
        },
        Config {
            listen_doh: vec![addr],
            ..none.clone()
        },
        Config {
            listen_dnscrypt: vec![addr],
            ..none
        },
    ];
    for (at, cfg) in configs.iter().enumerate() {
        let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
        dnscrypt::reconcile_dnscrypt(
            cfg,
            &generation.set,
            &generation.handler,
            &config_path,
            &Arc::default(),
            &Arc::default(),
            &Arc::default(),
        )
        .unwrap();
        generation.open(cfg, SocketPool::default());
        assert!(generation.set.streams.lock_recover().is_some(), "{at}");
        let mut client = TcpStream::connect(addr).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        generation.close();
        client.set_read_timeout(Some(DRAIN_IDLE / 10)).unwrap();
        let closed = matches!(client.read(&mut [0; 1]), Ok(0));
        assert!(closed, "{at}: 연결을 남겨 두고 돌아왔습니다");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn every_address_shares_the_connection_loops() {
    if !in_child() {
        return run_alone("transport::tests::every_address_shares_the_connection_loops");
    }
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    let cfg = Config {
        listen: vec![free_addr(), free_addr()],
        workers: 2,
        ..Config::default()
    };
    generation.open(&cfg, SocketPool::default());
    let threads = std::fs::read_dir("/proc/self/task").unwrap();
    let names = threads.map(|thread| {
        let name = thread.unwrap().path().join("comm");
        std::fs::read_to_string(name).unwrap()
    });
    let loops = names.filter(|name| name.starts_with("onetdns-loop-"));
    assert_eq!(loops.count(), cfg.workers);
    generation.close();
}

#[test]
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
    // 192.0.2.1 is reserved for documentation, so no machine has it.
    let addr: SocketAddr = "192.0.2.1:5443".parse().unwrap();
    let error = onetdns_core::udp::bind(addr).expect_err("문서용 주소에 바인드됐습니다");
    assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
    let text = listener_open_error("DNSCrypt", addr, &error);
    assert!(
        text.contains("listen on 0.0.0.0"),
        "수신할 주소를 알려야 합니다: {text}"
    );
}

fn slots_of(cfg: &Config, self_signed_file: Option<&std::path::Path>) -> TlsSlots {
    TlsSlots::new(PreparedTls::load(cfg, self_signed_file, TicketKeys::default()).unwrap())
}

#[test]
fn every_transport_keeps_its_own_ticket_key() {
    let cfg = Config {
        tls_self_signed_host: Some("localhost".to_string()),
        ..Config::default()
    };
    let keys = || TicketKeys::from_each([1, 2, 3, 4].map(|byte| Some([byte; 32].into())));
    let slots = TlsSlots::new(PreparedTls::load(&cfg, None, keys()).unwrap());
    assert_eq!(slots.ticket_keys().each(), keys().each());
}

#[test]
fn replacing_the_certificate_file_swaps_the_live_certificate() {
    let dir = ScratchDir::new();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let write = |host: &str| {
        let made = SelfSigned::server(host);
        std::fs::write(&cert_path, made.certificate_pem()).expect("인증서 저장");
        std::fs::write(&key_path, made.key_pem().as_bytes()).expect("개인키 저장");
    };
    write("first.test");

    let cfg = Config {
        tls_cert: Some(cert_path.clone()),
        tls_key: Some(key_path.clone()),
        ..Config::default()
    };
    let slots = slots_of(&cfg, None);
    let before = slots.dot.load().identity.clone();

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
    let after = slots.identity();
    assert_ne!(
        before.chain(),
        after.chain(),
        "수신 주소가 이전 인증서를 계속 내밉니다"
    );
    for served in [
        &slots.dot,
        &slots.doh,
        &slots.doq,
        &slots.doh3,
        &slots.control,
    ] {
        assert!(
            Arc::ptr_eq(&served.load().identity, &after),
            "전송 하나만 새 인증서로 갈렸습니다"
        );
    }

    let ca_path = dir.join("ca.pem");
    let write_ca = |name| {
        std::fs::write(&ca_path, SelfSigned::server(name).certificate_pem()).expect("CA 저장")
    };
    write_ca("ca-one.test");
    let mtls = Config {
        tls_client_ca: Some(ca_path.clone()),
        ..cfg.clone()
    };
    let mtls_slots = slots_of(&mtls, None);
    assert!(
        mtls_slots
            .refresh_certificate_files(&mtls)
            .expect("같은 CA 재확인")
            .is_empty(),
        "CA 번들이 그대로인데 교체했습니다"
    );
    write_ca("ca-two.test");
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
}

#[test]
fn a_dnscrypt_address_keeps_its_resolver_key_when_reopened_from_its_export() {
    let dir = ScratchDir::new();
    let config_path = Some(dir.join(CONFIG_FILE_NAME));
    let addr = free_addr();
    let cfg = Config {
        listen_dnscrypt: vec![addr],
        ..Config::default()
    };
    let open = |generation: &Generation| {
        dnscrypt::reconcile_dnscrypt(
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
    let mut pool = old.set.export().unwrap();
    let tcp = pool.take_tcp(SocketRole::Dnscrypt, addr);
    assert!(!tcp.is_empty(), "TCP 소켓을 넘기지 않았습니다");
    for socket in tcp {
        pool.put(SocketRole::Dnscrypt, addr, ListeningSocket::Tcp(socket));
    }
    old.close();

    let new = Generation::new(Ipv4Addr::new(192, 0, 2, 2));
    new.set.adopt(pool);
    open(&new);
    assert_eq!(
        dnscrypt_resolver_key(addr, &cfg.dnscrypt_provider_name),
        served
    );
    new.close();
}

#[test]
fn listeners_that_fail_together_leave_no_entry() {
    let dir = ScratchDir::new();
    let free = free_addr();
    let (held_tcp, held_udp, held) = tcp_udp_pair();
    for cfg in [
        Config {
            listen: vec![free, held],
            ..Config::default()
        },
        Config {
            listen: vec![],
            listen_dot: vec![free, held],
            tls_self_signed_host: Some("dns.test".into()),
            ..Config::default()
        },
    ] {
        let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 5));
        let registry = Arc::new(Mutex::new(Vec::new()));
        let opened = reconcile_listeners(
            &cfg,
            &generation.set,
            &generation.handler,
            &Arc::new(Mutex::new(None)),
            &registry,
            Some(&dir.join(CONFIG_FILE_NAME)),
        );
        assert!(opened.is_err(), "쓰이는 주소를 열었습니다");
        assert!(
            registry.lock().unwrap().is_empty(),
            "함께 닫힌 리스너가 목록에 남았습니다: {:?}",
            registry.lock().unwrap()
        );
        generation.close();
    }
    drop((held_tcp, held_udp));
}

#[test]
fn an_address_that_cannot_be_opened_leaves_the_listeners_in_use_alone() {
    let dir = ScratchDir::new();
    let (first, second) = (free_addr(), free_addr());
    let (held_tcp, held_udp, held) = tcp_udp_pair();
    let kinds: [(&str, fn(Vec<SocketAddr>) -> Config); 2] = [
        ("do53-tcp", |listen| Config {
            listen,
            ..Config::default()
        }),
        ("dot", |listen_dot| Config {
            listen: vec![],
            listen_dot,
            tls_self_signed_host: Some("dns.test".into()),
            ..Config::default()
        }),
    ];
    for (kind, on) in kinds {
        let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 7));
        let (tls, registry) = (Arc::default(), Arc::default());
        let reconcile = |addrs: &[SocketAddr], workers| {
            reconcile_listeners(
                &Config {
                    workers,
                    ..on(addrs.to_vec())
                },
                &generation.set,
                &generation.handler,
                &tls,
                &registry,
                Some(&dir.join(CONFIG_FILE_NAME)),
            )
        };
        let open = || {
            let entries = registry.lock().unwrap();
            let open = entries.iter().filter(|entry| entry.0 == kind);
            open.map(|entry| entry.2.clone()).collect::<Vec<_>>()
        };
        reconcile(&[first], 1).unwrap();
        assert!(reconcile(&[second, held], 1).is_err());
        assert_eq!(open(), [first.to_string()], "{kind}");
        assert!(
            TcpStream::connect_timeout(&first, Duration::from_secs(2)).is_ok(),
            "{kind}: 새 주소를 열기 전에 쓰던 주소를 닫았습니다"
        );
        reconcile(&[second], 1).unwrap();
        assert_eq!(open(), [second.to_string()], "{kind}");
        reconcile(&[second], 2).unwrap_or_else(|error| {
            panic!("{kind}: 같은 주소를 다시 열지 못했습니다: {error}");
        });
        assert_eq!(open(), [second.to_string()], "{kind}");
        generation.close();
    }
    drop((held_tcp, held_udp));
}

#[test]
fn a_port_moves_between_protocols_in_one_change() {
    let dir = ScratchDir::new();
    let config_path = dir.join(CONFIG_FILE_NAME);
    let addr = free_addr();
    let on = |https: bool| {
        let (wanted, unwanted) = if https {
            (vec![addr], vec![])
        } else {
            (vec![], vec![addr])
        };
        Config {
            listen: vec![],
            listen_doh: wanted.clone(),
            listen_doh3: wanted,
            listen_dot: unwanted.clone(),
            listen_doq: unwanted,
            tls_self_signed_host: Some("dns.test".into()),
            ..Config::default()
        }
    };
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 6));
    let tls = Arc::new(Mutex::new(None));
    let registry = Arc::new(Mutex::new(Vec::new()));
    for https in [true, false, true] {
        let cfg = on(https);
        reconcile_listeners(
            &cfg,
            &generation.set,
            &generation.handler,
            &tls,
            &registry,
            Some(&config_path),
        )
        .unwrap_or_else(|error| panic!("{https}: {error}"));
        let mut kinds: Vec<&str> = registry.lock().unwrap().iter().map(|e| e.0).collect();
        kinds.sort_unstable();
        let expected = if https {
            ["doh", "doh3"]
        } else {
            ["doq", "dot"]
        };
        assert_eq!(kinds, expected);
    }
    generation.close();
}

#[test]
fn a_dnscrypt_address_given_up_leaves_nothing_to_show() {
    let dir = ScratchDir::new();
    let (first, second) = (free_addr(), free_addr());
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 4));
    let tracker = Arc::new(Mutex::new(Vec::new()));
    let registry = Arc::new(Mutex::new(Vec::new()));
    let identity = Arc::new(Mutex::new(None));
    let open = |addr: Option<SocketAddr>| {
        let cfg = Config {
            listen_dnscrypt: addr.into_iter().collect(),
            ..Config::default()
        };
        dnscrypt::reconcile_dnscrypt(
            &cfg,
            &generation.set,
            &generation.handler,
            &Some(dir.join(CONFIG_FILE_NAME)),
            &tracker,
            &registry,
            &identity,
        )
    };
    open(Some(first)).expect("첫 주소");
    open(Some(second)).expect("옮긴 주소");
    let listed: Vec<String> = registry
        .lock()
        .unwrap()
        .iter()
        .map(|(_, configured, _)| configured.clone())
        .collect();
    assert_eq!(listed, [second.to_string()]);
    assert!(identity.lock().unwrap().is_some());
    open(None).expect("주소 없음");
    assert!(registry.lock().unwrap().is_empty());
    assert!(identity.lock().unwrap().is_none());
    generation.close();
}

#[test]
fn a_dnscrypt_address_opens_again_when_its_provider_changes() {
    let dir = ScratchDir::new();
    let addr = free_addr();
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 7));
    let tracker = Arc::new(Mutex::new(Vec::new()));
    let registry = Arc::new(Mutex::new(Vec::new()));
    let identity = Arc::new(Mutex::new(None));
    for provider in ["2.dnscrypt-cert.old.test", "2.dnscrypt-cert.new.test"] {
        let cfg = Config {
            listen_dnscrypt: vec![addr],
            dnscrypt_provider_name: provider.into(),
            ..Config::default()
        };
        dnscrypt::reconcile_dnscrypt(
            &cfg,
            &generation.set,
            &generation.handler,
            &Some(dir.join(CONFIG_FILE_NAME)),
            &tracker,
            &registry,
            &identity,
        )
        .unwrap_or_else(|error| panic!("{provider}: {error}"));
        dnscrypt_resolver_key(addr, provider);
        assert_eq!(registry.lock().unwrap().len(), 1, "{provider}");
    }
    generation.close();
}

#[test]
fn a_dnscrypt_listener_that_fails_to_open_leaves_nothing_behind() {
    let dir = ScratchDir::new();
    let (tcp, udp, addr) = tcp_udp_pair();
    drop(udp);
    let cfg = Config {
        listen_dnscrypt: vec![addr],
        ..Config::default()
    };
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 3));
    let tracker = Arc::new(Mutex::new(Vec::new()));
    let registry = Arc::new(Mutex::new(Vec::new()));
    let opened = dnscrypt::reconcile_dnscrypt(
        &cfg,
        &generation.set,
        &generation.handler,
        &Some(dir.join(CONFIG_FILE_NAME)),
        &tracker,
        &registry,
        &Arc::new(Mutex::new(None)),
    );
    assert!(
        opened.is_err(),
        "TCP 주소가 쓰이는 중인데 DNSCrypt 리스너가 열렸습니다"
    );
    assert!(
        tracker.lock().unwrap().is_empty(),
        "열지 못한 리스너의 인증서 갱신 작업이 세대 종료를 붙잡습니다"
    );
    assert!(
        registry.lock().unwrap().is_empty(),
        "열지 못한 리스너가 목록에 남았습니다"
    );
    drop(tcp);
    generation.close();
}

#[test]
fn odoh_target_key_survives_reload_and_is_never_replaced() {
    let dir = ScratchDir::new();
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
}

#[test]
fn ohttp_gateway_key_survives_reload_and_is_never_replaced() {
    let dir = ScratchDir::new();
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
}

#[test]
fn quic_reset_key_follows_the_private_key() {
    let dir = ScratchDir::new();
    let kept = dir.join("self-signed.pem");
    let cfg = Config {
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let token = |file: Option<&std::path::Path>| slots_of(&cfg, file).quic_reset.token(b"SERVERID");

    let first = token(Some(&kept));
    assert_eq!(token(Some(&kept)), first, "a restart with the same key");
    assert_ne!(token(None), first, "a new private key");
}

#[test]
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
    let dir = ScratchDir::new();
    let config_path = dir.join(CONFIG_FILE_NAME);
    let addr = free_addr();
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
            &Arc::new(Mutex::new(Vec::new())),
            Some(&config_path),
        )
    };
    reconcile(&plain).expect("DoH 리스너 열기");

    let key_file = dir.join(key_file);
    let mut enabled = enable(plain);
    std::fs::write(&key_file, "not hex").unwrap();
    let error = reconcile(&enabled).expect_err("깨진 키 파일로 켜면 안 됩니다");
    assert!(error.contains("corrupted"), "{error}");
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok(),
        "키를 읽기 전에 기존 DoH 리스너를 닫았습니다"
    );

    std::fs::remove_file(&key_file).unwrap();
    reconcile(&enabled).expect("새 키로 다시 열기");
    std::fs::write(&key_file, "not hex").unwrap();
    reconcile(&enabled).expect("열린 리스너는 키를 다시 읽지 않습니다");
    enabled.listen_doh.push(free_addr());
    let error = reconcile(&enabled).expect_err("새 리스너가 키 없이 열렸습니다");
    assert!(error.contains("corrupted"), "{error}");
    generation.close();
}
