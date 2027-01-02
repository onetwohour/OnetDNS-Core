use super::*;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::mpsc::Sender;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_core::tcp::DRAIN_IDLE;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::{free_addr, held_upstream, tcp_udp_pair};
use onetdns_core::IpNet;

use super::testing::memory_per_connection;
use crate::link::{ListeningSocket, SocketPool};
use crate::testing::{
    ask_tcp, ask_udp, dnscrypt_resolver_key, framed_query, handler_answering, handler_over,
    send_tcp, QueryLoad,
};
use crate::tls_material::slots::TlsSlots;
use crate::CONFIG_FILE_NAME;

#[cfg(target_os = "linux")]
use onetdns_core::test_process::{in_child, run_alone};
use onetdns_core::test_time::{wait_until, WAIT};

struct Generation {
    set: Arc<ListenerSet>,
    handler: Arc<onetdns_server::NativeServer>,
    dir: ScratchDir,
    tls: Arc<Mutex<Option<Arc<TlsSlots>>>>,
}

impl Generation {
    fn new(answer: Ipv4Addr) -> Self {
        Self::over(handler_answering(answer))
    }

    fn over(handler: onetdns_server::NativeServer) -> Self {
        Self {
            set: Arc::default(),
            handler: Arc::new(handler),
            dir: ScratchDir::new(),
            tls: Arc::default(),
        }
    }

    fn reconcile(&self, cfg: &Config) -> Result<(), String> {
        let path = Some(self.dir.join(CONFIG_FILE_NAME));
        let (set, handler, tls) = (&self.set, &self.handler, &self.tls);
        reconcile_listeners(cfg, set, handler, tls, path.as_deref())
    }

    fn open(&self, cfg: &Config) {
        self.reconcile(cfg).expect("수신 주소 열기");
    }

    fn open_from(&self, pool: SocketPool, cfg: &Config) {
        self.set.sockets.adopt(pool);
        self.open(cfg);
        self.set.sockets.drop_unclaimed();
    }

    fn close(&self) {
        self.set.close_all();
    }

    fn loops_holding_the_handler(&self) -> usize {
        Arc::strong_count(&self.handler) - 1
    }

    fn open_kinds(&self) -> Vec<&'static str> {
        let open = self.set.open_addresses();
        open.iter().map(|open| open.transport.name()).collect()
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
    let query = framed_query(1, "open.test");
    stream.write_all(&[prefix, &query].concat()).unwrap();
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
    old.open_from(first_pool, &cfg);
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
    new.open_from(handed, &cfg);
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
    generation.open_from(pool, &cfg);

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
    generation.open_from(pool, &cfg);

    let mut stream = answered_connection(addr, b"");
    stream.write_all(&[0]).unwrap();

    generation.set.stop_reading();
    assert!(
        !generation.set.drained(),
        "수락한 연결이 열려 있는 동안에는 다 비웠다고 알리지 않아야 합니다"
    );
    drop(stream);
    onetdns_core::test_time::wait_until(
        "수락한 연결이 닫히면 다 비웠다고 알려야 합니다",
        || generation.set.drained(),
    );
    generation.close();
}

#[test]
fn a_stopped_listener_is_drained_once_it_answered_what_it_took() {
    for transport in [
        onetdns_core::Transport::Do53Udp,
        onetdns_core::Transport::Do53Tcp,
    ] {
        let (upstream, asked, release) = held_upstream(Ipv4Addr::new(192, 0, 2, 1));
        let generation = Generation::over(handler_over(upstream));
        let cfg = Config {
            listen: vec![free_addr()],
            ..Config::default()
        };
        generation.open(&cfg);
        let addr = cfg.listen[0];
        let client = std::thread::spawn(move || match transport {
            onetdns_core::Transport::Do53Udp => ask_udp(addr, 1, "held.test"),
            _ => ask_tcp(addr, 1, "held.test"),
        });
        asked.recv_timeout(WAIT).unwrap();
        generation.set.stop_reading();
        assert!(!generation.set.drained(), "{transport:?}");
        release.send(()).unwrap();
        client
            .join()
            .unwrap()
            .expect("받은 질의에 답하지 않았습니다");
        wait_until("답을 마친 리스너가 비어야 합니다", || {
            generation.set.drained()
        });
        generation.close();
    }
}

#[test]
fn every_listener_hands_its_sockets_over_and_stops() {
    let cfg = Config {
        listen: vec![free_addr()],
        listen_dot: vec![free_addr()],
        listen_doh: vec![free_addr()],
        listen_doq: vec![free_addr()],
        listen_doh3: vec![free_addr()],
        listen_dnscrypt: vec![free_addr()],
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    generation.open(&cfg);
    let set = &generation.set;
    let mut pool = set.export().unwrap();
    for (role, addrs, handed) in [
        (SocketRole::Do53, &cfg.listen, [true, true]),
        (SocketRole::Dot, &cfg.listen_dot, [true, false]),
        (SocketRole::Doh, &cfg.listen_doh, [true, false]),
        (SocketRole::Doq, &cfg.listen_doq, [false, true]),
        (SocketRole::Doh3, &cfg.listen_doh3, [false, true]),
        (SocketRole::Dnscrypt, &cfg.listen_dnscrypt, [true, true]),
    ] {
        let tcp = !pool.take_tcp(role, addrs[0]).is_empty();
        let udp = !pool.take_udp(role, addrs[0]).is_empty();
        assert_eq!([tcp, udp], handed, "{}", role.label());
    }

    let quic = || [set.doq.have_ended(), set.doh3.have_ended()];
    let others = || {
        [
            set.plain.have_ended(),
            set.dot.have_ended(),
            set.doh.have_ended(),
            set.dnscrypt.have_ended(),
        ]
    };
    type Stop = fn(&ListenerSet);
    let stops: [(Stop, bool); 2] = [
        (ListenerSet::stop_reading_quic, false),
        (|set| drop(set.take_all(set.stop_reading())), true),
    ];
    for (stop, stops_all) in stops {
        assert_eq!((quic(), others()), ([false; 2], [false; 4]));
        stop(set);
        onetdns_core::test_time::wait_until("수신을 끝내야 합니다", || {
            (quic(), others()) == ([true; 2], [stops_all; 4])
        });
        generation.close();
        assert!(set.open_addresses().is_empty());
        assert_eq!(set.loops(), [None; 2]);
        generation.open(&cfg);
    }
    generation.close();
}

#[test]
fn the_connection_loops_follow_the_workers_and_end_with_tcp() {
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    let loops = || generation.set.loops();
    let mut cfg = Config {
        listen: vec![free_addr()],
        ..Config::default()
    };
    for (workers, do_tcp) in [(1, true), (2, true), (2, false), (1, true)] {
        (cfg.workers, cfg.do_tcp) = (workers, do_tcp);
        generation.open(&cfg);
        let expected = [Some(workers), do_tcp.then_some(workers)];
        assert_eq!(loops(), expected, "workers {workers}, TCP {do_tcp}");
        assert_eq!(TcpStream::connect(cfg.listen[0]).is_ok(), do_tcp);
        let kinds = &["do53-udp", "do53-tcp"][..1 + usize::from(do_tcp)];
        assert_eq!(generation.open_kinds(), kinds);
    }
    cfg.do_udp = false;
    generation.open(&cfg);
    assert_eq!(loops(), [None, Some(1)]);
    cfg.do_tcp = false;
    cfg.tls_self_signed_host = Some("dns.test".into());
    let quic: [fn(&mut Config) -> &mut Vec<SocketAddr>; 2] =
        [|cfg| &mut cfg.listen_doq, |cfg| &mut cfg.listen_doh3];
    for addresses in quic {
        *addresses(&mut cfg) = vec![free_addr()];
        generation.open(&cfg);
        assert_eq!(loops(), [None, Some(1)]);
        addresses(&mut cfg).clear();
        generation.open(&cfg);
        assert_eq!(loops(), [None; 2]);
    }
    generation.close();
}

#[test]
fn an_open_address_tells_the_port_it_was_given() {
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    let any = SocketAddr::from(([127, 0, 0, 1], 0));
    let cfg = Config {
        listen: vec![],
        listen_dot: vec![any],
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let slot = listeners::ListenerSlot::default();
    assert_eq!(slot.open_addresses(), []);
    slot.set(&generation.set);
    generation.open(&cfg);
    let open = slot.open_addresses();
    assert_eq!(open[0].configured, any);
    assert!(TcpStream::connect(open[0].bound).is_ok());
    generation.close();
    drop(generation);
    assert_eq!(slot.open_addresses(), [], "끝난 세대의 리스너를 알립니다");
}

#[test]
fn a_setting_reopens_only_the_listeners_that_read_it() {
    let proxied = free_addr();
    let cfg = Config {
        listen: vec![free_addr(), proxied],
        listen_dot: vec![free_addr()],
        listen_doh: vec![free_addr()],
        listen_doq: vec![free_addr()],
        listen_doh3: vec![free_addr()],
        listen_dnscrypt: vec![free_addr()],
        dnscrypt_relay: true,
        proxy_protocol_ports: vec![proxied.port()],
        tls_self_signed_host: Some("dns.test".into()),
        workers: 1,
        ..Config::default()
    };
    type Change = fn(&mut Config);
    let changes: [(Change, &[&str]); 13] = [
        (|_| {}, &[]),
        (|cfg| cfg.do_udp = false, &["plain", "proxied"]),
        (|cfg| cfg.do_tcp = false, &["plain", "proxied"]),
        (
            |cfg| cfg.proxy_protocol_trusted = vec![IpNet::host(cfg.listen[0].ip())],
            &["proxied"],
        ),
        (|cfg| cfg.doh_path = "/other".into(), &["doh", "doh3"]),
        (|cfg| cfg.odoh_target = true, &["doh", "doh3"]),
        (|cfg| cfg.ohttp_gateway = true, &["doh", "doh3"]),
        (
            |cfg| cfg.dnscrypt_provider_name = "2.dnscrypt-cert.other.test".into(),
            &["dnscrypt"],
        ),
        (|cfg| cfg.dnscrypt_relay = false, &["dnscrypt"]),
        (|cfg| cfg.dnscrypt_relay_ports = vec![5353], &["dnscrypt"]),
        (
            |cfg| cfg.dnscrypt_relay_allow_targets = vec!["192.0.2.0/24".parse().unwrap()],
            &["dnscrypt"],
        ),
        (|cfg| cfg.listen_dot.push(free_addr()), &["dnscrypt"]),
        (
            |cfg| cfg.workers = 2,
            &["plain", "proxied", "dot", "doh", "doq", "doh3", "dnscrypt"],
        ),
    ];
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    let set = &generation.set;
    let keys = || {
        let plain = set.plain.keys();
        [
            ("plain", plain[0].clone()),
            ("proxied", plain[1].clone()),
            ("dot", set.dot.keys()[0].clone()),
            ("doh", set.doh.keys()[0].clone()),
            ("doq", set.doq.keys()[0].clone()),
            ("doh3", set.doh3.keys()[0].clone()),
            ("dnscrypt", set.dnscrypt.keys()[0].clone()),
        ]
    };
    for (at, (change, reopened)) in changes.into_iter().enumerate() {
        generation.open(&cfg);
        let before = keys();
        let mut changed = cfg.clone();
        change(&mut changed);
        generation.open(&changed);
        let after = keys();
        let differing = before.iter().zip(&after).filter(|(old, new)| old != new);
        let differing: Vec<_> = differing.map(|((kind, _), _)| *kind).collect();
        assert_eq!(differing, reopened, "{at}번째 변경");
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
    generation.open(&cfg);
    assert!(ask_tcp(addr, 1, "bare.test").is_err());
    answered_connection(addr, b"PROXY TCP4 127.0.0.1 127.0.0.1 1111 53\r\n");
    generation.close();
}

#[test]
fn each_protocol_holds_the_loops_until_its_connections_have_closed() {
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
        generation.open(cfg);
        assert!(generation.set.loops()[1].is_some(), "{at}");
        let mut client = TcpStream::connect(addr).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        generation.close();
        assert_eq!(generation.loops_holding_the_handler(), 0, "{at}");
        client.set_read_timeout(Some(DRAIN_IDLE / 10)).unwrap();
        let closed = matches!(client.read(&mut [0; 1]), Ok(0));
        assert!(closed, "{at}: 연결을 남겨 두고 돌아왔습니다");
    }
}

fn with_a_query_unanswered() -> (Generation, TcpStream, Sender<()>) {
    let (upstream, asked, release) = held_upstream(Ipv4Addr::new(192, 0, 2, 1));
    let generation = Generation::over(handler_over(upstream));
    let cfg = Config {
        listen: vec![free_addr()],
        workers: 2,
        ..Config::default()
    };
    generation.open(&cfg);
    let client = send_tcp(cfg.listen[0], 1, "held.test").unwrap();
    asked.recv_timeout(WAIT).unwrap();
    (generation, client, release)
}

#[test]
fn a_query_without_an_answer_does_not_keep_the_loops_past_the_drain_limit() {
    let (generation, mut client, _release) = with_a_query_unanswered();
    generation.close();
    assert_eq!(generation.loops_holding_the_handler(), 0);
    let read = client.read(&mut [0; 1]).unwrap();
    assert_eq!(read, 0, "답할 때까지 기다렸습니다");
}

#[test]
fn an_answer_within_the_drain_limit_still_goes_out() {
    wait_until("닫는 동안 온 답을 보내지 않았습니다", || {
        let (generation, mut client, release) = with_a_query_unanswered();
        std::thread::scope(|scope| {
            scope.spawn(|| generation.close());
            wait_until("루프를 끝내지 않았습니다", || {
                generation.set.loops() == [None, None]
            });
            std::thread::sleep(Duration::from_millis(50));
            release.send(()).unwrap();
            client.read(&mut [0; 1]).unwrap() == 1
        })
    });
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
    generation.open(&cfg);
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
fn listeners_that_fail_together_leave_no_entry() {
    let free = free_addr();
    let (held_tcp, held_udp, held) = tcp_udp_pair();
    let kinds: [(&str, fn(&mut Config) -> &mut Vec<SocketAddr>); 6] = [
        ("Plain DNS", |cfg| &mut cfg.listen),
        ("DoT", |cfg| &mut cfg.listen_dot),
        ("DoH", |cfg| &mut cfg.listen_doh),
        ("DoQ", |cfg| &mut cfg.listen_doq),
        ("DoH3", |cfg| &mut cfg.listen_doh3),
        ("DNSCrypt", |cfg| &mut cfg.listen_dnscrypt),
    ];
    for (label, listed) in kinds {
        let mut cfg = Config {
            listen: vec![],
            tls_self_signed_host: Some("dns.test".into()),
            ..Config::default()
        };
        *listed(&mut cfg) = vec![free, held];
        let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 5));
        let refused = generation.reconcile(&cfg).unwrap_err();
        let expected = format!("Could not open the {label} listening address: {held}: ");
        assert!(refused.starts_with(&expected), "{refused}");
        let open = generation.set.open_addresses();
        assert!(
            open.is_empty(),
            "함께 닫혀야 할 리스너가 남았습니다: {open:?}"
        );
        assert!(
            TcpStream::connect_timeout(&free, Duration::from_secs(2)).is_err(),
            "함께 닫힌 주소가 연결을 받습니다"
        );
        generation.close();
    }
    drop((held_tcp, held_udp));
}

#[test]
fn an_address_that_cannot_be_opened_leaves_the_listeners_in_use_alone() {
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
        let reconcile = |addrs: &[SocketAddr], workers| {
            generation.reconcile(&Config {
                workers,
                ..on(addrs.to_vec())
            })
        };
        let open = || {
            let open = generation.set.open_addresses().into_iter();
            let open = open.filter(|open| open.transport.name() == kind);
            open.map(|open| open.bound).collect::<Vec<_>>()
        };
        reconcile(&[first], 1).unwrap();
        assert!(reconcile(&[second, held], 1).is_err());
        assert_eq!(open(), [first], "{kind}");
        assert!(
            TcpStream::connect_timeout(&first, Duration::from_secs(2)).is_ok(),
            "{kind}: 새 주소를 열기 전에 쓰던 주소를 닫았습니다"
        );
        reconcile(&[second], 1).unwrap();
        assert_eq!(open(), [second], "{kind}");
        reconcile(&[second], 2).unwrap_or_else(|error| {
            panic!("{kind}: 같은 주소를 다시 열지 못했습니다: {error}");
        });
        assert_eq!(open(), [second], "{kind}");
        generation.close();
    }
    drop((held_tcp, held_udp));
}

#[test]
fn one_change_moves_every_address_to_another_protocol() {
    let addrs = [(); 7].map(|()| free_addr());
    let named = |cfg: &Config| {
        let each = [
            ("do53-udp", &cfg.listen),
            ("do53-tcp", &cfg.listen),
            ("dot", &cfg.listen_dot),
            ("doh", &cfg.listen_doh),
            ("doq", &cfg.listen_doq),
            ("doh3", &cfg.listen_doh3),
            ("dnscrypt", &cfg.listen_dnscrypt),
        ];
        let each = each.into_iter();
        let mut named: Vec<_> = each
            .flat_map(|(name, addrs)| addrs.iter().map(move |addr| (name, *addr)))
            .collect();
        named.sort();
        named
    };
    let on = |addrs: &[SocketAddr]| Config {
        listen: vec![addrs[0]],
        listen_dot: vec![addrs[1]],
        listen_doh: vec![addrs[2]],
        listen_doq: vec![addrs[3]],
        listen_doh3: vec![addrs[4]],
        listen_dnscrypt: vec![addrs[5]],
        workers: 1,
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let mut both = on(&addrs);
    for listed in [
        &mut both.listen_dot,
        &mut both.listen_doh,
        &mut both.listen_doq,
        &mut both.listen_doh3,
        &mut both.listen_dnscrypt,
    ] {
        listed.push(free_addr());
    }
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 6));
    for cfg in [both, on(&addrs), on(&addrs[1..]), on(&addrs)] {
        generation.open(&cfg);
        let open = generation.set.open_addresses();
        let mut open: Vec<_> = open
            .iter()
            .map(|open| (open.transport.name(), open.bound))
            .collect();
        open.sort();
        assert_eq!(open, named(&cfg));
    }
    generation.close();
}

#[test]
fn a_port_another_protocol_wants_is_given_up_first() {
    const TCP: u8 = 1;
    const UDP: u8 = 2;
    type Listen = fn(&mut Config, SocketAddr);
    let kinds: [(&str, u8, Listen); 8] = [
        ("plain", TCP, |cfg, at| {
            (cfg.listen, cfg.do_udp) = (vec![at], false);
        }),
        ("plain", UDP, |cfg, at| {
            (cfg.listen, cfg.do_tcp) = (vec![at], false);
        }),
        ("dot", TCP, |cfg, at| cfg.listen_dot = vec![at]),
        ("doh", TCP, |cfg, at| cfg.listen_doh = vec![at]),
        ("doq", UDP, |cfg, at| cfg.listen_doq = vec![at]),
        ("doh3", UDP, |cfg, at| cfg.listen_doh3 = vec![at]),
        ("dnscrypt", TCP | UDP, |cfg, at| {
            cfg.listen_dnscrypt = vec![at];
        }),
        ("dashboard", TCP, |cfg, at| cfg.control_listen = Some(at)),
    ];
    let addr = free_addr();
    let config = |listen: Listen| {
        let mut cfg = Config {
            listen: vec![],
            workers: 1,
            tls_self_signed_host: Some("dns.test".into()),
            ..Config::default()
        };
        listen(&mut cfg, addr);
        cfg
    };
    for (held, over, listen) in &kinds[..7] {
        let cfg = config(*listen);
        for (wanted, by, listen) in &kinds {
            let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
            let set = &generation.set;
            generation.open(&cfg);
            assert!(!set.open_addresses().is_empty(), "{held}");
            set.free_ports_for(&config(*listen));
            let freed = set.open_addresses().is_empty();
            let in_the_way = held != wanted && over & by != 0;
            assert_eq!(freed, in_the_way, "{held} {over}, {wanted} {by}");
            generation.close();
        }
    }
}

#[test]
fn a_dnscrypt_address_given_up_leaves_nothing_to_show() {
    let (first, second) = (free_addr(), free_addr());
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 4));
    let open = |addr: Option<SocketAddr>| {
        generation.open(&Config {
            listen: vec![],
            listen_dnscrypt: addr.into_iter().collect(),
            ..Config::default()
        });
    };
    open(Some(first));
    open(Some(second));
    let listed = generation.set.open_addresses();
    let expected = listeners::OpenAddress {
        transport: onetdns_core::Transport::DnsCrypt,
        configured: second,
        bound: second,
    };
    assert_eq!(listed, [expected]);
    let identity = generation.set.dnscrypt_identity().expect("제공자");
    assert_eq!(
        identity.provider_name,
        Config::default().dnscrypt_provider_name
    );
    open(None);
    assert!(generation.set.open_addresses().is_empty());
    assert!(generation.set.dnscrypt_identity().is_none());
    generation.close();
}

#[test]
fn a_dnscrypt_address_opens_again_when_its_provider_changes() {
    let addr = free_addr();
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 7));
    for provider in ["2.dnscrypt-cert.old.test", "2.dnscrypt-cert.new.test"] {
        generation.open(&Config {
            listen: vec![],
            listen_dnscrypt: vec![addr],
            dnscrypt_provider_name: provider.into(),
            ..Config::default()
        });
        dnscrypt_resolver_key(addr, provider);
        assert_eq!(generation.open_kinds(), ["dnscrypt"], "{provider}");
    }
    generation.close();
}

#[test]
fn a_dnscrypt_listener_that_fails_to_open_leaves_nothing_behind() {
    let (tcp, udp, addr) = tcp_udp_pair();
    drop(udp);
    let cfg = Config {
        listen: vec![],
        listen_dnscrypt: vec![addr],
        ..Config::default()
    };
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 3));
    assert!(
        generation.reconcile(&cfg).is_err(),
        "TCP 주소가 쓰이는 중인데 DNSCrypt 리스너가 열렸습니다"
    );
    assert!(
        generation.set.open_addresses().is_empty(),
        "열지 못한 리스너가 목록에 남았습니다"
    );
    drop(tcp);
    generation.close();
}

#[test]
fn a_corrupt_key_file_opens_no_listener_and_closes_none() {
    type Addresses = fn(&mut Config) -> &mut Vec<SocketAddr>;
    let doh: Addresses = |cfg| &mut cfg.listen_doh;
    let doh3: Addresses = |cfg| &mut cfg.listen_doh3;
    let dnscrypt: Addresses = |cfg| &mut cfg.listen_dnscrypt;
    let enable: fn(&mut Config) = |cfg| cfg.odoh_target = true;
    corrupt_key("odoh-target.key", enable, &[doh, doh3]);
    corrupt_key(
        "ohttp-gateway.key",
        |cfg| cfg.ohttp_gateway = true,
        &[doh, doh3],
    );
    let enable = |cfg: &mut Config| cfg.listen_dnscrypt = vec![free_addr()];
    corrupt_key("dnscrypt-provider.key", enable, &[dnscrypt]);
}

fn corrupt_key(
    key_file: &str,
    enable: fn(&mut Config),
    read_by: &[fn(&mut Config) -> &mut Vec<SocketAddr>],
) {
    let doh = free_addr();
    let mut cfg = Config {
        listen: vec![],
        listen_doh: vec![doh],
        listen_doh3: vec![doh],
        tls_self_signed_host: Some("dns.test".into()),
        ..Config::default()
    };
    let generation = Generation::new(Ipv4Addr::new(192, 0, 2, 1));
    generation.open(&cfg);

    let path = generation.dir.join(key_file);
    enable(&mut cfg);
    let refused = |cfg: &Config| {
        std::fs::write(&path, "not hex").unwrap();
        let error = generation.reconcile(cfg).expect_err(key_file);
        assert!(error.contains("corrupted"), "{error}");
        assert!(
            TcpStream::connect_timeout(&doh, Duration::from_secs(2)).is_ok(),
            "{key_file}: 키를 읽기 전에 쓰던 리스너를 닫았습니다"
        );
    };
    refused(&cfg);
    std::fs::remove_file(&path).unwrap();
    generation.open(&cfg);
    for addresses in read_by {
        let mut more = cfg.clone();
        addresses(&mut more).push(free_addr());
        refused(&more);
    }
    generation
        .reconcile(&cfg)
        .expect("열린 리스너는 키를 다시 읽지 않습니다");
    generation.close();
}
