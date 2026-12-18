use super::*;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use onetdns_proto::{RData, Record, ResponseCode};

use crate::testing::{a_answer, base, spawn_server};

#[test]
fn recursion_policy_rejection_is_not_reported_as_transport_failure() {
    let recursor = Recursor::new(vec![], Duration::from_millis(10));
    let blocked: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let zone = Name::root();
    let query = make_query(&Name::from_str("example").unwrap(), RecordType::A, false);

    assert!(matches!(
        recursor.query_any(&[blocked], &query, &zone, recursor.query_deadline()),
        Err(RecurseError::NoReachableNs)
    ));
}

#[test]
fn authority_exchange_obeys_the_shared_resolution_deadline() {
    let blackhole = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = blackhole.local_addr().unwrap();
    let recursor = Recursor::new(vec![], Duration::from_secs(2))
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let zone = Name::root();
    let query = make_query(&Name::from_str("example").unwrap(), RecordType::A, false);
    let started = Instant::now();

    assert!(matches!(
        recursor.query_any(
            &[server],
            &query,
            &zone,
            Instant::now() + Duration::from_millis(80)
        ),
        Err(RecurseError::NoResponse)
    ));
    assert!(
        started.elapsed() < Duration::from_millis(750),
        "전체 해석 마감시각이 서버별 2초 timeout보다 우선해야 함"
    );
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
    let n = lowercase_name(&Name::from_str("WwW.Example.COM").unwrap());
    assert_eq!(n.to_ascii_lower(), "www.example.com");
    assert!(
        n.labels()
            .eq([b"www".as_slice(), b"example".as_slice(), b"com".as_slice()]),
        "라벨 바이트가 실제 소문자"
    );

    let mut query = make_query(
        &Name::from_str("WwW.Example.COM").unwrap(),
        RecordType::A,
        true,
    );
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
        "리액터 레인도 쓰는 공통 경로가 설정을 따라야 한다"
    );
}

#[test]
fn caps_for_id_exact_match_rejects_case_mismatch() {
    let q = |s: &str| {
        vec![Question {
            name: Name::from_str(s).unwrap(),
            qtype: RecordType::A,
            qclass: DnsClass::IN,
        }]
    };
    assert!(questions_case_exact(
        &q("WwW.eXample.com"),
        &q("WwW.eXample.com")
    ));

    assert!(!questions_case_exact(
        &q("www.example.com"),
        &q("WWW.example.com")
    ));
}

#[test]
fn caps_for_id_rejects_wire_question_case_mismatch_end_to_end() {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let server = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let Ok((size, peer)) = socket.recv_from(&mut buf) else {
            return;
        };
        let Ok(request) = Message::parse(&buf[..size]) else {
            return;
        };
        let mut response = base(&request);
        let original_name = request.questions[0].name.clone();
        let mut labels: Vec<Vec<u8>> = original_name.labels().map(<[u8]>::to_vec).collect();
        'outer: for label in &mut labels {
            for byte in label {
                if byte.is_ascii_alphabetic() {
                    *byte = if byte.is_ascii_lowercase() {
                        byte.to_ascii_uppercase()
                    } else {
                        byte.to_ascii_lowercase()
                    };
                    break 'outer;
                }
            }
        }
        response.questions[0].name = Name::from_labels(labels).unwrap();
        response.answers.push(Record::new(
            original_name,
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 80)),
        ));
        let _ = socket.send_to(&response.try_encode().unwrap(), peer);
    });

    let recursor = Recursor::new(vec![], Duration::from_millis(500))
        .with_caps_for_id(true)
        .with_server_acl(vec![], vec!["127.0.0.0/8".parse().unwrap()]);
    let zone = Name::root();
    let request = Message::query(
        7,
        Name::from_str("manyletters.example").unwrap(),
        RecordType::A,
    );
    assert!(matches!(
        recursor.query_any(&[server], &request, &zone, recursor.query_deadline()),
        Err(RecurseError::NoResponse)
    ));
}

/// What real authorities do with large answers: without a TCP retry the delegation cannot be
/// followed.
fn spawn_truncating_server(
    bind_ip: &str,
    port: u16,
    respond: impl Fn(&Message) -> Message + Send + Sync + 'static,
) -> SocketAddr {
    let addr: SocketAddr = format!("{bind_ip}:{port}").parse().unwrap();

    let udp = onetdns_core::udp::bind(addr).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = udp.recv_from(&mut buf) {
            let Ok(req) = Message::parse(&buf[..n]) else {
                continue;
            };
            let mut m = base(&req);
            m.header.truncated = true;
            if let Ok(wire) = m.try_encode() {
                let _ = udp.send_to(&wire, from);
            }
        }
    });

    spawn_tcp_server(addr, respond)
}

fn spawn_tcp_server(
    addr: SocketAddr,
    respond: impl Fn(&Message) -> Message + Send + Sync + 'static,
) -> SocketAddr {
    use std::io::{Read, Write};
    let respond = std::sync::Arc::new(respond);
    let listener = std::net::TcpListener::bind(addr).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let respond = respond.clone();
            std::thread::spawn(move || {
                let mut len = [0u8; 2];
                while stream.read_exact(&mut len).is_ok() {
                    let want = u16::from_be_bytes(len) as usize;
                    let mut body = vec![0u8; want];
                    if stream.read_exact(&mut body).is_err() {
                        return;
                    }
                    let Ok(req) = Message::parse(&body) else {
                        return;
                    };
                    let Ok(wire) = respond(&req).try_encode() else {
                        return;
                    };
                    let framed = (wire.len() as u16).to_be_bytes();
                    if stream.write_all(&framed).is_err() || stream.write_all(&wire).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[test]
/// An answer that does not fit one UDP datagram arrives truncated; without a TCP retry the
/// delegation cannot be followed. The retry lives in the exchange layer below; this checks it
/// through the recursive path. The UDP side is left empty on purpose, so only a TCP retry
/// passes.
fn a_truncated_referral_is_refetched_over_tcp() {
    const PORT: u16 = 5405;

    spawn_truncating_server("127.0.0.36", PORT, move |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        m.authorities.push(Record::new(
            Name::from_str("big").unwrap(),
            3600,
            RData::Ns(Name::from_str("ns.big").unwrap()),
        ));
        m.additionals.push(Record::new(
            Name::from_str("ns.big").unwrap(),
            3600,
            RData::A(Ipv4Addr::new(127, 0, 0, 37)),
        ));
        let _ = q;
        m
    });

    spawn_server("127.0.0.37", PORT, move |req| {
        let q = req.questions.first().unwrap().clone();
        let mut m = base(req);
        m.header.authoritative = true;
        if q.name.to_ascii_lower() == "host.big" && q.qtype == RecordType::A {
            m.answers.push(Record::new(
                Name::from_str("host.big").unwrap(),
                3600,
                RData::A(Ipv4Addr::new(10, 0, 0, 36)),
            ));
        }
        m
    });

    let root_server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 36)), PORT);
    let rec = Recursor::new(vec![root_server], Duration::from_secs(3))
        .with_port(PORT)
        .with_test_loopback();
    let resp = rec
        .resolve(&Name::from_str("host.big").unwrap(), RecordType::A)
        .expect("절단된 위임을 TCP로 다시 받아 따라갈 수 있어야 합니다");
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert!(
        resp.answers.iter().any(
            |record| matches!(&record.rdata, RData::A(ip) if *ip == Ipv4Addr::new(10, 0, 0, 36))
        ),
        "최종 답을 얻지 못했습니다"
    );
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

    let timeout = Duration::from_secs(4);
    let rec = Recursor::new(vec![], timeout).with_test_loopback();
    let zone = Name::from_str("cap.test").unwrap();
    let query = make_query(
        &Name::from_str("host.cap.test").unwrap(),
        RecordType::A,
        false,
    );
    let started = Instant::now();
    assert!(rec
        .query_any(&[first, second, third], &query, &zone, rec.query_deadline())
        .is_err());

    let per_server = timeout / 3;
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

    let switch = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let silent = onetdns_core::udp::bind(([127, 0, 0, 88], 5422)).unwrap();
    let first = silent.local_addr().unwrap();
    let flip = switch.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while silent.recv_from(&mut buf).is_ok() {
            flip.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    });
    let answer = |req: &Message, ip: Ipv4Addr| {
        let mut m = base(req);
        m.header.authoritative = true;
        let q = req.questions.first().unwrap().clone();
        m.answers.push(Record::new(q.name, 300, RData::A(ip)));
        m
    };
    let second = spawn_server("127.0.0.89", PORT, move |req| answer(req, FORGED));
    spawn_tcp_server(second, move |req| answer(req, REAL));

    let rec = Recursor::new(vec![], Duration::from_secs(3))
        .with_test_loopback()
        .with_authority_tcp(switch);
    let zone = Name::from_str("switch.test").unwrap();
    let query = make_query(
        &Name::from_str("host.switch.test").unwrap(),
        RecordType::A,
        false,
    );
    let resp = rec
        .query_any(&[first, second], &query, &zone, rec.query_deadline())
        .expect("둘째 서버의 답을 받아야 합니다");
    assert!(
        matches!(resp.answers.first().map(|r| &r.rdata), Some(RData::A(ip)) if *ip == REAL),
        "판정이 켜진 뒤에도 UDP로 물어 가로챈 답을 받았습니다: {resp:?}"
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
    let answer = |ip: Ipv4Addr| {
        move |req: &Message| {
            let mut m = base(req);
            m.header.authoritative = true;
            let q = req.questions.first().unwrap().clone();
            m.answers.push(Record::new(q.name, 60, RData::A(ip)));
            m
        }
    };
    let slow_ip = Ipv4Addr::new(127, 0, 0, 78);
    let fast_ip = Ipv4Addr::new(127, 0, 0, 79);
    let slow = spawn_server(&slow_ip.to_string(), PORT, {
        let respond = answer(slow_ip);
        move |req: &Message| {
            std::thread::sleep(SLOW_DELAY);
            respond(req)
        }
    });
    let fast = spawn_server(&fast_ip.to_string(), PORT, answer(fast_ip));

    let rec = Recursor::new(vec![], Duration::from_secs(4)).with_test_loopback();
    let zone = Name::from_str("race.test").unwrap();
    let query = make_query(
        &Name::from_str("host.race.test").unwrap(),
        RecordType::A,
        false,
    );
    let started = Instant::now();
    let resp = rec
        .query_any(&[slow, fast], &query, &zone, rec.query_deadline())
        .expect("둘째 서버의 답을 받아야 합니다");
    let elapsed = started.elapsed();

    assert!(
        matches!(resp.answers.first().map(|r| &r.rdata), Some(RData::A(ip)) if *ip == fast_ip),
        "{resp:?}"
    );
    assert!(
        elapsed >= UNKNOWN_SERVER_PATIENCE && elapsed < SLOW_DELAY,
        "둘째 서버에 물은 시점이 기대와 다릅니다: {elapsed:?}"
    );
    assert!(
        rec.srtt(slow.ip())
            .is_some_and(|ms| u128::from(ms) >= UNKNOWN_SERVER_PATIENCE.as_millis()),
        "답을 기다리다 만 서버의 왕복 시간이 기록되지 않았습니다"
    );
    assert_eq!(rec.order_by_infra(&[slow, fast], &zone), vec![fast, slow]);
}

mod opportunistic_encryption {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use onetdns_forward::OpportunisticEncryption;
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

    /// Counts the queries it receives; while `silent` is set it keeps connections but
    /// answers nothing. The certificate names nothing the client knows.
    fn dot_server(ip: Ipv4Addr, silent: Arc<AtomicBool>) -> (u16, Arc<AtomicUsize>) {
        let ck = rcgen::generate_simple_self_signed(vec!["unrelated.test".to_string()]).unwrap();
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
        let port = listener.local_addr().unwrap().port();
        let asked = Arc::new(AtomicUsize::new(0));
        let counted = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let (cfg, silent, counted) = (cfg.clone(), silent.clone(), counted.clone());
                std::thread::spawn(move || {
                    let Ok(mut tls) = server_handshake(&mut stream, &cfg) else {
                        return;
                    };
                    let mut buf = Vec::new();
                    loop {
                        let framed_len = |buf: &[u8]| {
                            (buf.len() >= 2)
                                .then(|| 2 + usize::from(u16::from_be_bytes([buf[0], buf[1]])))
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
                        counted.fetch_add(1, Ordering::SeqCst);
                        if silent.load(Ordering::SeqCst) {
                            continue;
                        }
                        let out = answer(&req).try_encode().unwrap();
                        let mut framed = (out.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&out);
                        if tls.write_app(&mut stream, &framed).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, asked)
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

    fn ask(rec: &Recursor, servers: &[SocketAddr]) -> Result<Message, RecurseError> {
        let zone = Name::from_str("adot.test").unwrap();
        let query = make_query(
            &Name::from_str("host.adot.test").unwrap(),
            RecordType::A,
            false,
        );
        rec.query_any(servers, &query, &zone, rec.query_deadline())
    }

    fn recursor(encryption: OpportunisticEncryption) -> Recursor {
        Recursor::new(vec![], Duration::from_secs(4))
            .with_test_loopback()
            .with_opportunistic_encryption(Some(encryption))
    }

    #[test]
    /// The first answer comes in plaintext and starts a probe, which moves on to DoT since DoQ
    /// is closed; once DoT answers, the server is asked over it only.
    fn a_server_offering_dot_is_asked_over_it_after_a_probe() {
        let ip = Ipv4Addr::new(127, 0, 0, 150);
        let (server, plain_asked) = plain_server(ip);
        let (dot_port, dot_asked) = dot_server(ip, Arc::new(AtomicBool::new(false)));
        let encryption = OpportunisticEncryption::with_ports(dot_port, closed_udp_port(ip));
        let rec = recursor(encryption);

        ask(&rec, &[server]).unwrap();
        assert_eq!(plain_asked.load(Ordering::SeqCst), 1);
        assert!(wait_until(PROBED, || encryption
            .route(server.ip())
            .is_some()));

        let response = ask(&rec, &[server]).unwrap();
        assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
        assert_eq!(plain_asked.load(Ordering::SeqCst), 1, "asked over DoT only");
        assert_eq!(
            dot_asked.load(Ordering::SeqCst),
            2,
            "the probe, then the query"
        );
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
        let rec = recursor(encryption);

        for _ in 0..5 {
            let response = ask(&rec, &[server]).unwrap();
            assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(plain_asked.load(Ordering::SeqCst), 5);
        assert!(wait_until(PROBED, || accepts.load(Ordering::SeqCst) == 1));
        for _ in 0..3 {
            ask(&rec, &[server]).unwrap();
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
        let silent = Arc::new(AtomicBool::new(false));
        let (dot_port, dot_asked) = dot_server(ip, silent.clone());
        let encryption = OpportunisticEncryption::with_ports(dot_port, closed_udp_port(ip));
        let rec = recursor(encryption);

        ask(&rec, &[server]).unwrap();
        assert!(wait_until(PROBED, || encryption
            .route(server.ip())
            .is_some()));
        silent.store(true, Ordering::SeqCst);
        let (plain_before, dot_before) = (
            plain_asked.load(Ordering::SeqCst),
            dot_asked.load(Ordering::SeqCst),
        );

        let started = Instant::now();
        let response = ask(&rec, &[server]).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
        let patience = rec.server_patience(server.ip())
            * onetdns_forward::Encryption::Dot.round_trips_on_new_connection();
        assert!(
            elapsed >= patience && elapsed < Duration::from_secs(1),
            "{elapsed:?}"
        );
        assert_eq!(plain_asked.load(Ordering::SeqCst), plain_before + 1);
        assert_eq!(dot_asked.load(Ordering::SeqCst), dot_before + 1);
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
        let (dot_port, dot_asked) = dot_server(dot_ip, Arc::new(AtomicBool::new(false)));
        let encryption = OpportunisticEncryption::with_ports(dot_port, closed_udp_port(dot_ip));
        let rec = recursor(encryption);
        let zone = [plain_only, encrypting];
        let plain_asked = || {
            plain_only_asked.load(Ordering::SeqCst) + encrypting_plain_asked.load(Ordering::SeqCst)
        };

        ask(&rec, &zone).unwrap();
        assert!(wait_until(PROBED, || encryption
            .route(encrypting.ip())
            .is_some()));
        assert_eq!(encryption.route(plain_only.ip()), None);
        let plain_before = plain_asked();

        let response = ask(&rec, &zone).unwrap();
        assert_eq!(response.answers[0].rdata, RData::A(ANSWER));
        assert_eq!(plain_asked(), plain_before, "nothing in plaintext");
        assert_eq!(
            dot_asked.load(Ordering::SeqCst),
            2,
            "the probe, then the query"
        );
    }
}
