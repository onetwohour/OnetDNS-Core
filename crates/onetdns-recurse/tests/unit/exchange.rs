use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use onetdns_proto::{RData, Record};

use crate::testing::{a_answer, asking_order, base, referral, spawn_server, spawn_tcp_server};

fn ask(recursor: &Recursor, name: &str) -> Result<Message, RecurseError> {
    recursor.resolve(&Name::from_str(name).unwrap(), RecordType::A)
}

fn address(answer: &Message) -> Ipv4Addr {
    match answer.answers[0].rdata {
        RData::A(ip) => ip,
        _ => panic!("주소가 없는 답입니다: {answer:?}"),
    }
}

#[test]
fn a_server_refused_by_policy_is_never_asked() {
    let internal = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    internal.set_nonblocking(true).unwrap();
    let root = internal.local_addr().unwrap();
    let recursor = Recursor::new(vec![root], Duration::from_secs(1));
    assert_eq!(
        ask(&recursor, "example").err(),
        Some(RecurseError::NoReachableNs),
        "정책으로 막은 서버를 답하지 않은 서버로 알렸습니다"
    );
    assert!(internal.recv_from(&mut [0; 512]).is_err());
}

#[test]
fn a_silent_server_is_not_waited_on_past_the_time_of_the_query() {
    let silent = onetdns_core::udp::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let root = silent.local_addr().unwrap();
    let recursor = Recursor::new(vec![root], MIN_SERVER_TIMEOUT / 4).with_test_loopback();
    let started = Instant::now();
    assert_eq!(
        ask(&recursor, "example").err(),
        Some(RecurseError::NoResponse)
    );
    assert!(started.elapsed() < MIN_SERVER_TIMEOUT);
}

#[test]
fn caps_for_id_randomizes_but_preserves_name() {
    let n = Name::from_str("www.Example.com").unwrap();

    for _ in 0..50 {
        let r = randomize_name_case(&n);
        assert!(r.eq_ignore_case(&n), "0x20: 대소문자 무시 시 동일 이름");
        assert_eq!(r.to_ascii_lower(), "www.example.com");
    }

    let differs = (0..50).any(|_| {
        randomize_name_case(&n)
            .labels()
            .iter()
            .zip(n.labels())
            .any(|(a, b)| a != b)
    });
    assert!(differs, "0x20: 랜덤화로 바이트가 바뀌어야 함");
}

#[test]
fn lowercase_outgoing_normalizes_name() {
    let mut query = make_query(&Name::from_str("WwW.Example.COM").unwrap(), RecordType::A);
    Recursor::with_default_roots(Duration::from_secs(1))
        .with_caps_for_id(false)
        .with_lowercase_outgoing(true)
        .apply_outgoing_case(&mut query);
    assert!(
        query.questions[0].name.labels().eq([
            b"www".as_slice(),
            b"example".as_slice(),
            b"com".as_slice()
        ]),
        "소문자로 묻는 설정을 따르지 않았습니다"
    );
}

#[test]
/// The forged reply over UDP has all right but the case of one letter.
fn a_reply_that_does_not_echo_the_case_is_asked_for_over_tcp() {
    const FORGED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 66);
    const REAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 80);
    let server = spawn_server("127.0.0.224", 5459, |req| {
        let mut forged = a_answer(req, FORGED);
        let mut label = req.questions[0].name.labels().next().unwrap().to_vec();
        label[0] ^= 0x20;
        forged.questions[0].name = Name::from_labels(vec![label]).unwrap();
        forged
    });
    spawn_tcp_server(server, |req| a_answer(req, REAL));
    for (caps_for_id, expected) in [(true, REAL), (false, FORGED)] {
        let recursor = Recursor::new(vec![server], Duration::from_secs(2))
            .with_test_loopback()
            .with_caps_for_id(caps_for_id);
        let answer = ask(&recursor, "example").expect("해석 성공");
        assert_eq!(address(&answer), expected, "0x20 {caps_for_id}");
    }
}

#[test]
/// Without it a delegation too large for a datagram could not be followed.
fn a_reply_cut_short_is_asked_for_over_tcp() {
    const PORT: u16 = 5405;
    const REAL: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 36);
    let of_root = |req: &Message| referral(req, "big", "ns.big", Ipv4Addr::new(127, 0, 0, 37));
    let truncated = |mut m: Message| {
        m.header.truncated = true;
        m.try_encode().unwrap()
    };
    let cuts: [(u8, &str, fn(Message) -> Vec<u8>); 3] = [
        (36, "TC 와 온전한 답", truncated),
        (38, "TC 와 빈 답", |m| {
            let mut empty = base(&m);
            empty.header.truncated = true;
            empty.try_encode().unwrap()
        }),
        (39, "TC 없이 잘린 답", |m| {
            let whole = m.try_encode().unwrap();
            whole[..whole.len() - 3].to_vec()
        }),
    ];
    spawn_server("127.0.0.37", PORT, |req| a_answer(req, REAL));
    for (last, how, cut) in cuts {
        let udp = onetdns_core::udp::bind(([127, 0, 0, last], PORT)).unwrap();
        let root = spawn_tcp_server(udp.local_addr().unwrap(), of_root);
        std::thread::spawn(move || {
            let mut buf = [0; 1500];
            while let Ok((n, from)) = udp.recv_from(&mut buf) {
                let req = Message::parse(&buf[..n]).unwrap();
                udp.send_to(&cut(of_root(&req)), from).unwrap();
            }
        });
        let recursor = Recursor::new(vec![root], Duration::from_secs(2))
            .with_port(PORT)
            .with_test_loopback();
        let answer = ask(&recursor, "host.big");
        assert_eq!(answer.as_ref().map(address), Ok(REAL), "{how}");
    }
}

#[test]
/// The truncated reply gives a round-trip time but no answer, so it clears no failure.
fn a_server_that_truncates_and_refuses_tcp_is_taken_out_of_rotation() {
    let server = spawn_server("127.0.0.1", 0, |req| {
        let mut m = base(req);
        m.header.truncated = true;
        m
    });
    let recursor = Recursor::new(vec![server], Duration::from_millis(500)).with_test_loopback();
    for _ in 0..3 {
        assert_eq!(
            ask(&recursor, "example").err(),
            Some(RecurseError::NoResponse)
        );
    }
    assert!(recursor.srtt(server.ip()).is_some());
    let asked = asking_order(&recursor, &[server], &Name::root());
    assert!(asked.is_empty(), "TCP 로 답하지 않는 서버를 계속 묻습니다");
}

#[test]
fn authority_tcp_switch_bypasses_intercepted_udp() {
    const PORT: u16 = 5412;
    const FORGED: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
    const REAL: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 44);

    let answer = |req: &Message, ip: Ipv4Addr| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        m.header.authoritative = true;
        if q.qtype == RecordType::A {
            m.answers.push(Record::new(q.name, 300, RData::A(ip)));
        }
        m
    };
    let addr = spawn_server("127.0.0.44", PORT, move |req| answer(req, FORGED));
    spawn_tcp_server(addr, move |req| answer(req, REAL));

    let switch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rec = Recursor::new(vec![addr], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback()
        .with_authority_tcp(switch.clone());
    let resolve = |name: &str| {
        let resp = rec
            .resolve(&Name::from_str(name).unwrap(), RecordType::A)
            .expect("답을 받아야 합니다");
        resp.answers
            .iter()
            .find_map(|record| match record.rdata {
                RData::A(ip) => Some(ip),
                _ => None,
            })
            .expect("주소 답이 있어야 합니다")
    };

    assert_eq!(resolve("udp.intercept"), FORGED);
    switch.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(rec.authority_over_tcp());
    assert_eq!(
        resolve("tcp.intercept"),
        REAL,
        "판정을 켰는데도 UDP로 물어 가로챈 답을 받았습니다"
    );
}

#[test]
/// The first two servers are silent. Without the cap the third would be asked as soon as its
/// turn comes; with it, only after one of the first exchanges times out.
fn a_query_waits_on_at_most_two_exchanges_at_once() {
    const PORT: u16 = 5423;
    let silent = |ip: [u8; 4]| {
        let sock = onetdns_core::udp::bind((ip, PORT)).unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while sock.recv_from(&mut buf).is_ok() {}
        });
        addr
    };
    let first = silent([127, 0, 0, 90]);
    let second = silent([127, 0, 0, 91]);
    let third_sock = onetdns_core::udp::bind(([127, 0, 0, 92], PORT)).unwrap();
    let third = third_sock.local_addr().unwrap();
    let asked_third = Arc::new(Mutex::new(None::<Instant>));
    let record = asked_third.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while third_sock.recv_from(&mut buf).is_ok() {
            record.lock().unwrap().get_or_insert_with(Instant::now);
        }
    });

    // Each server gets longer than the first two take to be asked.
    let timeout = Duration::from_secs(3);
    let per_server = timeout / 3;
    let rec = Recursor::new(vec![first, second, third], timeout).with_test_loopback();
    let started = Instant::now();
    assert!(ask(&rec, "host").is_err());

    let asked = asked_third
        .lock()
        .unwrap()
        .map(|at| at.duration_since(started))
        .expect("앞의 교환이 끝나면 셋째 서버에도 물어야 합니다");
    assert!(
        asked >= per_server,
        "앞의 두 교환이 답을 기다리는 동안 셋째 서버에도 물었습니다: {asked:?}"
    );
}

#[test]
/// The flag turns on when the startup check ends, mid-resolution for anything started earlier.
/// Choosing the transport once per server list would keep asking the remaining servers over the
/// intercepted UDP.
fn authority_tcp_switch_applies_to_servers_asked_after_it_turns_on() {
    const PORT: u16 = 5422;
    const FORGED: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 88);
    const REAL: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 88);

    let switch = Arc::new(AtomicBool::new(false));
    let silent = onetdns_core::udp::bind(([127, 0, 0, 88], PORT)).unwrap();
    let first = silent.local_addr().unwrap();
    let flip = switch.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while silent.recv_from(&mut buf).is_ok() {
            flip.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    });
    let second = spawn_server("127.0.0.89", PORT, |req| a_answer(req, FORGED));
    spawn_tcp_server(second, |req| a_answer(req, REAL));

    let rec = Recursor::new(vec![first, second], Duration::from_secs(3))
        .with_test_loopback()
        .with_authority_tcp(switch);
    let resp = ask(&rec, "host").expect("둘째 서버의 답을 받아야 합니다");
    assert_eq!(
        address(&resp),
        REAL,
        "판정이 켜진 뒤에도 UDP로 물어 가로챈 답을 받았습니다"
    );
}

#[test]
/// The first server is new, so after `UNKNOWN_SERVER_PATIENCE` the second is asked too. Waiting
/// for the first delays by its lag; abandoning it loses an answer about to arrive. The late
/// server gets an RTT of at least the time waited and goes last next time.
fn a_slow_server_is_raced_by_the_next_one() {
    const PORT: u16 = 5420;
    /// Must be shorter than the per-server timeout.
    const SLOW_DELAY: Duration = Duration::from_millis(1500);
    let slow_ip = Ipv4Addr::new(127, 0, 0, 78);
    let fast_ip = Ipv4Addr::new(127, 0, 0, 79);
    let slow = spawn_server(&slow_ip.to_string(), PORT, move |req| {
        std::thread::sleep(SLOW_DELAY);
        a_answer(req, slow_ip)
    });
    let fast = spawn_server(&fast_ip.to_string(), PORT, move |req| {
        a_answer(req, fast_ip)
    });

    let rec = Recursor::new(vec![slow, fast], Duration::from_secs(4)).with_test_loopback();
    let started = Instant::now();
    let resp = ask(&rec, "host").expect("둘째 서버의 답을 받아야 합니다");
    let elapsed = started.elapsed();

    assert_eq!(address(&resp), fast_ip);
    assert!(
        elapsed >= UNKNOWN_SERVER_PATIENCE && elapsed < SLOW_DELAY,
        "둘째 서버에 물은 시점이 기대와 다릅니다: {elapsed:?}"
    );
    assert!(
        rec.srtt(slow.ip())
            .is_some_and(|ms| u128::from(ms) >= UNKNOWN_SERVER_PATIENCE.as_millis()),
        "답을 기다리다 만 서버의 왕복 시간이 기록되지 않았습니다"
    );
    assert_eq!(
        asking_order(&rec, &[slow, fast], &Name::root()),
        vec![fast, slow]
    );
}

mod opportunistic_encryption {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use onetdns_forward::OpportunisticEncryption;
    use onetdns_proto::ResponseCode;
    use onetdns_tls::{server_handshake, signer_from_pkcs8_der, ServerConfig};

    const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 80);

    fn answer(req: &Message) -> Message {
        a_answer(req, ANSWER)
    }

    /// Counts the queries it answers.
    fn plain_server(ip: Ipv4Addr) -> (SocketAddr, Arc<AtomicUsize>) {
        let sock = onetdns_core::udp::bind((ip, 0)).unwrap();
        let addr = sock.local_addr().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok((n, from)) = sock.recv_from(&mut buf) {
                if let Ok(req) = Message::parse(&buf[..n]) {
                    counted.fetch_add(1, Ordering::SeqCst);
                    let _ = sock.send_to(&answer(&req).try_encode().unwrap(), from);
                }
            }
        });
        (addr, asked)
    }

    /// What a DoT server does with a query.
    #[derive(Clone, Copy)]
    enum Reply {
        Answer,
        Refuse,
        /// The connection stays open.
        Silence,
        HangUp,
    }

    struct DotServer {
        port: u16,
        reply: Arc<Mutex<Reply>>,
        asked: Arc<AtomicUsize>,
    }

    impl DotServer {
        /// It answers every query. Its certificate names nothing the client knows.
        fn start(ip: Ipv4Addr) -> Self {
            let ck =
                rcgen::generate_simple_self_signed(vec!["unrelated.test".to_string()]).unwrap();
            let (sign_scheme, sign) = signer_from_pkcs8_der(&ck.key_pair.serialize_der()).unwrap();
            let cfg = Arc::new(ServerConfig {
                cert_chain: vec![ck.cert.der().to_vec()],
                sign_scheme,
                sign,
                alpn: vec![b"dot".to_vec()],
                client_ca: None,
                resumption: None,
                key_exchange: Default::default(),
            });
            let listener = TcpListener::bind((ip, 0)).unwrap();
            let server = Self {
                port: listener.local_addr().unwrap().port(),
                reply: Arc::new(Mutex::new(Reply::Answer)),
                asked: Arc::new(AtomicUsize::new(0)),
            };
            let (reply, asked) = (server.reply.clone(), server.asked.clone());
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let (cfg, reply, asked) = (cfg.clone(), reply.clone(), asked.clone());
                    std::thread::spawn(move || Self::serve(stream, cfg, &reply, &asked));
                }
            });
            server
        }

        fn serve(
            mut stream: TcpStream,
            cfg: Arc<ServerConfig>,
            reply: &Mutex<Reply>,
            asked: &AtomicUsize,
        ) {
            let Ok(mut tls) = server_handshake(&mut stream, cfg) else {
                return;
            };
            let mut buf = Vec::new();
            loop {
                let framed_len = |buf: &[u8]| {
                    (buf.len() >= 2).then(|| 2 + usize::from(u16::from_be_bytes([buf[0], buf[1]])))
                };
                while framed_len(&buf).is_none_or(|len| buf.len() < len) {
                    match tls.read_app(&mut stream) {
                        Ok(chunk) if !chunk.is_empty() => buf.extend_from_slice(&chunk),
                        _ => return,
                    }
                }
                let len = framed_len(&buf).unwrap();
                let req = Message::parse(&buf[2..len]).unwrap();
                buf.drain(..len);
                asked.fetch_add(1, Ordering::SeqCst);
                let out = match *reply.lock().unwrap() {
                    Reply::Answer => answer(&req),
                    Reply::Refuse => {
                        let mut refusal = base(&req);
                        refusal.header.rcode = ResponseCode::Refused.0;
                        refusal
                    }
                    Reply::Silence => continue,
                    Reply::HangUp => return,
                };
                let out = out.try_encode().unwrap();
                let mut framed = (out.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&out);
                if tls.write_app(&mut stream, &framed).is_err() {
                    return;
                }
            }
        }

        fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }

        fn switch_to(&self, reply: Reply) {
            *self.reply.lock().unwrap() = reply;
        }
    }

    fn closed_udp_port(ip: Ipv4Addr) -> u16 {
        onetdns_core::udp::bind((ip, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// A closed UDP port reports nothing on Windows, so a probe reaches DoT only once DoQ has
    /// timed out.
    const PROBED: Duration = Duration::from_secs(10);

    fn wait_until(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
        let until = Instant::now() + limit;
        while Instant::now() < until {
            if done() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        done()
    }

    fn recursor(servers: Vec<SocketAddr>, encryption: OpportunisticEncryption) -> Recursor {
        Recursor::new(servers, Duration::from_secs(4))
            .with_test_loopback()
            .with_opportunistic_encryption(Some(encryption))
    }

    /// The first answer comes in plaintext and starts a probe, which moves on to DoT since DoQ is
    /// closed.
    fn learn_route(rec: &Recursor, encryption: OpportunisticEncryption, server: SocketAddr) {
        ask(rec, "host").unwrap();
        assert!(wait_until(PROBED, || encryption
            .route(server.ip())
            .is_some()));
    }

    #[test]
    fn a_server_offering_dot_is_asked_over_it_after_a_probe() {
        let ip = Ipv4Addr::new(127, 0, 0, 150);
        let (server, plain_asked) = plain_server(ip);
        let dot = DotServer::start(ip);
        let encryption = OpportunisticEncryption::with_ports(dot.port, closed_udp_port(ip));
        let rec = recursor(vec![server], encryption);

        learn_route(&rec, encryption, server);
        assert_eq!(plain_asked.load(Ordering::SeqCst), 1);
        let mut rungs = Vec::new();
        rec.rungs(&[server], &Name::root(), Instant::now(), &mut rungs)
            .unwrap();
        assert_eq!(rungs.len(), 2);
        assert_eq!(
            rec.per_server_timeout(&rungs, 0),
            rec.timeout,
            "한 서버에 묻는 두 방법이 시간을 나눠 받았습니다"
        );

        let response = ask(&rec, "host").unwrap();
        assert_eq!(address(&response), ANSWER);
        assert_eq!(plain_asked.load(Ordering::SeqCst), 1, "asked over DoT only");
        assert_eq!(dot.asked(), 2, "the probe, then the query");
    }

    #[test]
    fn a_server_that_refuses_over_dot_is_not_asked_again_in_plaintext() {
        let ip = Ipv4Addr::new(127, 0, 0, 240);
        let (server, plain_asked) = plain_server(ip);
        let dot = DotServer::start(ip);
        let encryption = OpportunisticEncryption::with_ports(dot.port, closed_udp_port(ip));
        let rec = recursor(vec![server], encryption);
        learn_route(&rec, encryption, server);
        dot.switch_to(Reply::Refuse);
        assert_eq!(ask(&rec, "host").err(), Some(RecurseError::NoReachableNs));
        assert_eq!(plain_asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    /// The other server answers, so the one whose DoT broke is not asked in plaintext.
    fn a_dot_connection_that_breaks_is_not_held_against_the_server() {
        let ip = Ipv4Addr::new(127, 0, 0, 241);
        let (server, _) = plain_server(ip);
        let (other, _) = plain_server(Ipv4Addr::new(127, 0, 0, 242));
        let dot = DotServer::start(ip);
        let encryption = OpportunisticEncryption::with_ports(dot.port, closed_udp_port(ip));
        let rec = recursor(vec![server, other], encryption);
        learn_route(&rec, encryption, server);
        rec.record_rtt(ip.into(), Duration::from_secs(1));
        dot.switch_to(Reply::HangUp);
        let rank = || rec.rank(ip.into(), &Name::root(), Instant::now());
        let (before, dot_before) = (rank(), dot.asked());
        ask(&rec, "host").unwrap();
        assert!(dot.asked() > dot_before);
        assert_eq!(rank(), before);
    }

    #[test]
    /// DoT resets and DoQ is closed: every query is answered in plaintext, and neither is
    /// tried again within the damping period.
    fn a_server_without_encryption_is_answered_in_plaintext_and_not_probed_again() {
        let ip = Ipv4Addr::new(127, 0, 0, 151);
        let (server, plain_asked) = plain_server(ip);
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let dot_port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let counted = accepts.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                counted.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        let encryption = OpportunisticEncryption::with_ports(dot_port, closed_udp_port(ip));
        let rec = recursor(vec![server], encryption);

        for _ in 0..5 {
            let response = ask(&rec, "host").unwrap();
            assert_eq!(address(&response), ANSWER);
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(plain_asked.load(Ordering::SeqCst), 5);
        assert!(wait_until(PROBED, || accepts.load(Ordering::SeqCst) == 1));
        for _ in 0..3 {
            ask(&rec, "host").unwrap();
        }
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(accepts.load(Ordering::SeqCst), 1, "DoT is probed once");
        assert_eq!(encryption.route(server.ip()), None);
    }

    #[test]
    /// When DoT stops answering, the plaintext query goes out after the encrypted patience
    /// rather than after the encrypted exchange times out, and the query makes no more than
    /// those two exchanges.
    fn a_silent_encrypted_server_is_raced_in_plaintext_within_the_budget() {
        let ip = Ipv4Addr::new(127, 0, 0, 152);
        let (server, plain_asked) = plain_server(ip);
        let dot = DotServer::start(ip);
        let encryption = OpportunisticEncryption::with_ports(dot.port, closed_udp_port(ip));
        let rec = recursor(vec![server], encryption);

        learn_route(&rec, encryption, server);
        dot.switch_to(Reply::Silence);
        let (plain_before, dot_before) = (plain_asked.load(Ordering::SeqCst), dot.asked());

        let started = Instant::now();
        let response = ask(&rec, "host").unwrap();
        let elapsed = started.elapsed();
        assert_eq!(address(&response), ANSWER);
        let patience = rec.server_patience(server.ip())
            * onetdns_forward::Encryption::Dot.round_trips_on_new_connection();
        assert!(
            elapsed >= patience && elapsed < Duration::from_secs(1),
            "{elapsed:?}"
        );
        assert_eq!(plain_asked.load(Ordering::SeqCst), plain_before + 1);
        assert_eq!(dot.asked(), dot_before + 1);
        assert_eq!(
            encryption.route(server.ip()),
            None,
            "인내 시간을 넘긴 암호화 경로를 다음 질의도 씁니다"
        );
    }

    #[test]
    /// Of a zone's two servers only the second offers DoT. The plaintext answer from the first
    /// starts probes of both, and from then on the zone is asked over DoT and not in plaintext.
    fn a_zone_is_asked_over_the_server_that_offers_encryption() {
        let plain_ip = Ipv4Addr::new(127, 0, 0, 153);
        let dot_ip = Ipv4Addr::new(127, 0, 0, 154);
        let (plain_only, plain_only_asked) = plain_server(plain_ip);
        let (encrypting, encrypting_plain_asked) = plain_server(dot_ip);
        let dot = DotServer::start(dot_ip);
        let encryption = OpportunisticEncryption::with_ports(dot.port, closed_udp_port(dot_ip));
        let rec = recursor(vec![plain_only, encrypting], encryption);
        let plain_asked = || {
            plain_only_asked.load(Ordering::SeqCst) + encrypting_plain_asked.load(Ordering::SeqCst)
        };

        learn_route(&rec, encryption, encrypting);
        assert_eq!(encryption.route(plain_only.ip()), None);
        let plain_before = plain_asked();

        let response = ask(&rec, "host").unwrap();
        assert_eq!(address(&response), ANSWER);
        assert_eq!(plain_asked(), plain_before, "nothing in plaintext");
        assert_eq!(dot.asked(), 2, "the probe, then the query");
    }
}
