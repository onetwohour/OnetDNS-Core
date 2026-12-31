use super::*;

mod client {
    use super::*;
    use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::thread;

    use onetdns_core::MutexExt;
    use onetdns_http2::{AppResponse, HttpReply, Oblivious, TestServer};
    use onetdns_proto::{Message, Name, RData, Record, RecordType};
    use onetdns_tls::{server_handshake, TlsStream};

    use crate::forwarder::Forwarder;
    use crate::testing::reactor::Lane;
    use crate::testing::tls::server_config;
    use crate::upstream::{HttpServer, HttpVersion, Upstream};

    const LIMIT: Duration = Duration::from_secs(5);

    fn query(id: u16) -> Message {
        Message::query(id, Name::from_str("page.test").unwrap(), RecordType::A)
    }

    struct ProxyAndTarget {
        key: Mutex<TargetKey>,
        addr: SocketAddr,
        relay: Relay,
        config_fetches: AtomicUsize,
        relayed_to: Mutex<Vec<(String, String)>>,
        connections: AtomicUsize,
        spoils: AtomicBool,
    }

    impl ProxyAndTarget {
        fn serve(&self, request: Oblivious<'_>) -> AppResponse<'static> {
            AppResponse::Http(match request {
                Oblivious::OdohConfigs => {
                    self.config_fetches.fetch_add(1, Ordering::Relaxed);
                    HttpReply::odoh_configs(self.key.lock_recover().configs())
                }
                Oblivious::Odoh(message) => return self.target(message),
                Oblivious::OdohProxied {
                    host,
                    path,
                    message,
                } => self.proxy(host, path, message),
                _ => return AppResponse::Status("404"),
            })
        }

        fn target(&self, message: &[u8]) -> AppResponse<'static> {
            let key = self.key.lock_recover();
            let (query, response) = match key.open_query(message) {
                Ok(opened) => opened,
                Err(OdohError::UnknownKey) => return AppResponse::Status("401"),
                Err(_) => return AppResponse::Status("400"),
            };
            let request = Message::parse(&query).unwrap();
            assert_eq!(request.header.id, 0, "an ID could tie queries together");
            let mut answer = Message::default();
            answer.header.id = request.header.id;
            answer.header.response = true;
            answer.questions = request.questions.clone();
            answer.answers.push(Record::new(
                request.questions[0].name.clone(),
                60,
                RData::A(Ipv4Addr::new(192, 0, 2, 7)),
            ));
            let sealed = response.seal(&answer.try_encode().unwrap()).unwrap();
            AppResponse::Http(HttpReply::sealed(ObliviousMedia::Odoh, sealed))
        }

        fn proxy(&self, host: String, path: String, message: &[u8]) -> HttpReply {
            let media = ObliviousMedia::Odoh;
            if self.spoils.load(Ordering::Relaxed) {
                return HttpReply::sealed(media, message.to_vec());
            }
            let timeout = Duration::from_secs(5);
            let relayed = self
                .relay
                .send(self.addr, "dns.test", &path, message, media, timeout);
            self.relayed_to.lock_recover().push((host, path));
            match relayed {
                Ok(Relayed::Message(message)) => HttpReply::sealed(media, message),
                Ok(Relayed::Status(status)) => HttpReply::received_status(status),
                Err(error) => HttpReply::proxy_error("502", error.proxy_status()),
            }
        }
    }

    fn serve() -> (Arc<ProxyAndTarget>, Arc<TrustStore>) {
        let (tls, trust) = server_config(b"h2");
        let tls = Arc::new(tls);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Arc::new(ProxyAndTarget {
            key: Mutex::new(TargetKey::new(PrivateKey::generate())),
            addr: listener.local_addr().unwrap(),
            relay: Relay::with_trust(trust.clone()),
            config_fetches: AtomicUsize::new(0),
            relayed_to: Mutex::new(Vec::new()),
            connections: AtomicUsize::new(0),
            spoils: AtomicBool::new(false),
        });
        let shared = server.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut tcp) = stream else { continue };
                let (tls, server) = (tls.clone(), shared.clone());
                server.connections.fetch_add(1, Ordering::Relaxed);
                thread::spawn(move || {
                    let Ok(conn) = server_handshake(&mut tcp, tls) else {
                        return;
                    };
                    let mut stream = TlsStream::new(conn, tcp);
                    let _ = TestServer::new("/dns-query", |_, _| Err("404"))
                        .oblivious_by(&|request| server.serve(request))
                        .h2(&mut stream);
                });
            }
        });
        (server, trust)
    }

    fn lane(server: &ProxyAndTarget, trust: &Arc<TrustStore>) -> Lane {
        let target = format!("dns.test:{}", server.addr.port());
        let path = proxy_request_path("/dns-query", &target, "/dns-query");
        let upstream = Upstream::odoh(
            server.addr,
            HttpServer::new(HttpVersion::Two, "dns.test", path),
            "dns.test",
            server.addr,
        );
        Forwarder::with_upstreams(vec![upstream], LIMIT)
            .with_trust(trust.clone())
            .on_a_lane()
    }

    #[test]
    fn a_spoiled_answer_does_not_cost_the_proxy_its_connection() {
        let (server, trust) = serve();
        let lane = lane(&server, &trust);
        lane.resolve(&query(1)).unwrap();
        let before = server.connections.load(Ordering::Relaxed);
        server.spoils.store(true, Ordering::Relaxed);
        for id in [2, 3] {
            let refused = lane.resolve(&query(id));
            assert_eq!(refused.err(), Some(ForwardError::BadResponse));
        }
        assert_eq!(server.connections.load(Ordering::Relaxed), before);
    }

    #[test]
    fn queries_go_through_the_proxy_and_follow_a_key_change() {
        let (server, trust) = serve();
        let using = lane(&server, &trust);
        for id in [1, 2] {
            let answer = using.resolve(&query(id)).unwrap();
            assert_eq!(answer.header.id, id);
            assert!(matches!(
                answer.answers[0].rdata,
                RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 7)
            ));
        }
        let renewed_in = || {
            using
                .next_renewal()
                .unwrap()
                .saturating_duration_since(Instant::now())
        };
        assert!(renewed_in() > Duration::from_secs(60 * 60));
        assert_eq!(server.config_fetches.load(Ordering::Relaxed), 1);
        assert_eq!(
            server.relayed_to.lock_recover()[0],
            (
                format!("dns.test:{}", server.addr.port()),
                "/dns-query".into()
            )
        );

        *server.key.lock_recover() = TargetKey::new(PrivateKey::generate());
        let refused = using.resolve(&query(3)).unwrap_err().to_string();
        assert!(
            refused.contains("401; its key may have changed"),
            "{refused}"
        );
        assert!(renewed_in() <= Duration::from_secs(300));
        assert_eq!(
            server.config_fetches.load(Ordering::Relaxed),
            1,
            "a fetch right after the 401 would tie this server's address to the query"
        );
        lane(&server, &trust)
            .resolve(&query(4))
            .expect("a key fetched anew opens the query");
        assert_eq!(server.relayed_to.lock_recover().len(), 4);
    }

    fn answer_once(
        answered: &AtomicBool,
        connection: &TcpStream,
        request: Oblivious<'_>,
    ) -> AppResponse<'static> {
        let (media, message) = match request {
            Oblivious::Odoh(message) => (ObliviousMedia::Odoh, message),
            Oblivious::OhttpRelayed { message, .. } => (ObliviousMedia::Ohttp, message),
            other => unreachable!("{other:?}"),
        };
        if answered.swap(true, Ordering::Relaxed) {
            connection.shutdown(Shutdown::Both).unwrap();
            return AppResponse::Reset;
        }
        let reversed = message.iter().rev().copied().collect();
        AppResponse::Http(HttpReply::sealed(media, reversed))
    }

    fn serve_answering_once() -> (SocketAddr, Arc<TrustStore>, Arc<AtomicUsize>) {
        let (tls, trust) = server_config(b"h2");
        let tls = Arc::new(tls);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut tcp) = stream else { continue };
                let connection = tcp.try_clone().unwrap();
                let (tls, requests) = (tls.clone(), counted.clone());
                thread::spawn(move || {
                    let Ok(conn) = server_handshake(&mut tcp, tls) else {
                        return;
                    };
                    let mut stream = TlsStream::new(conn, tcp);
                    let answered = AtomicBool::new(false);
                    let _ = TestServer::new("/dns-query", |_, _| Err("404"))
                        .oblivious_by(&|request| {
                            requests.fetch_add(1, Ordering::Relaxed);
                            answer_once(&answered, &connection, request)
                        })
                        .h2(&mut stream);
                });
            }
        });
        (addr, trust, requests)
    }

    #[test]
    /// RFC 9458 forbids sending an Encapsulated Request again; an ODoH message may go again.
    fn only_odoh_messages_are_sent_again_after_a_pooled_connection_ends() {
        let (addr, trust, requests) = serve_answering_once();
        let relay = Relay::with_trust(trust);
        let send = |path, media| {
            relay.send(
                addr,
                "dns.test",
                path,
                b"abc",
                media,
                Duration::from_secs(5),
            )
        };
        let answered = Ok(Relayed::Message(b"cba".to_vec()));

        assert_eq!(send("/relay", ObliviousMedia::Ohttp), answered);
        assert_eq!(
            send("/relay", ObliviousMedia::Ohttp),
            Err(RelayError::ConnectionTerminated)
        );
        assert_eq!(requests.load(Ordering::Relaxed), 2);

        assert_eq!(send("/dns-query", ObliviousMedia::Odoh), answered);
        assert_eq!(send("/dns-query", ObliviousMedia::Odoh), answered);
        assert_eq!(
            requests.load(Ordering::Relaxed),
            5,
            "the second ODoH message went on the pooled connection, then on a new one"
        );
    }

    fn ask(conn: &mut DohConn) -> bool {
        let media = ObliviousMedia::Odoh;
        let client = &mut conn.client;
        client
            .oblivious_probed("dns.test", "/dns-query", b"abc", media, |_| {})
            .is_ok()
    }

    fn answered(addr: SocketAddr, trust: &Arc<TrustStore>) -> (Destination, DohConn) {
        let scope = crate::trust::tls_cache_scope(trust);
        let deadline = Instant::now() + Duration::from_secs(5);
        let Ok(mut conn) = doh::connect_h2((addr, "dns.test"), deadline, trust, scope) else {
            panic!("테스트 서버에 연결하지 못했습니다");
        };
        assert!(ask(&mut conn), "연결마다 첫 요청에는 답합니다");
        ((addr, "dns.test".to_string(), scope), conn)
    }

    #[test]
    fn a_connection_its_server_closed_is_not_open() {
        let (addr, trust, _) = serve_answering_once();
        let (target, mut conn) = answered(addr, &trust);
        assert!(conn.still_open(&target));
        assert!(!ask(&mut conn));
        assert!(!conn.still_open(&target));
    }

    #[test]
    fn the_retry_after_a_dead_pooled_connection_connects_anew() {
        let (addr, trust, requests) = serve_answering_once();
        let relay = Relay::with_trust(trust.clone());
        for _ in 0..2 {
            let (target, conn) = answered(addr, &trust);
            pool().put(target, conn);
        }
        assert_eq!(
            relay.send(
                addr,
                "dns.test",
                "/dns-query",
                b"abc",
                ObliviousMedia::Odoh,
                Duration::from_secs(5),
            ),
            Ok(Relayed::Message(b"cba".to_vec())),
            "두 번째 죽은 연결이 아니라 새 연결로 보내야 합니다"
        );
        assert_eq!(requests.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn proxy_request_paths_encode_the_target_as_the_uri_template_does() {
        assert_eq!(
            proxy_request_path("/proxy", "odoh.example:8443", "/dns-query"),
            "/proxy?targethost=odoh.example%3A8443&targetpath=%2Fdns-query"
        );
        assert_eq!(
            proxy_request_path("/p", "[2001:db8::1]", "/a~b_c.d-e"),
            "/p?targethost=%5B2001%3Adb8%3A%3A1%5D&targetpath=%2Fa~b_c.d-e"
        );
    }
}

#[test]
fn relay_reports_a_target_it_cannot_reach() {
    assert_eq!(
        Relay::default().send(
            onetdns_core::test_sockets::free_addr(),
            "odoh.test",
            "/q",
            b"sealed",
            ObliviousMedia::Ohttp,
            Duration::from_secs(10)
        ),
        Err(RelayError::ConnectionRefused)
    );
    assert_eq!(
        RelayError::ConnectionRefused.proxy_status(),
        "connection_refused"
    );
}

#[test]
fn a_target_silent_or_gone_in_the_handshake_is_no_tls_error() {
    let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = target.local_addr().unwrap();
    let send = |timeout| {
        let media = ObliviousMedia::Ohttp;
        Relay::default().send(addr, "odoh.test", "/q", b"sealed", media, timeout)
    };
    let silent = send(Duration::from_millis(100));
    assert_eq!(silent, Err(RelayError::ConnectionTimeout));
    let hang_up = std::thread::spawn(move || [(); 2].map(|()| drop(target.accept())));
    let gone = send(Duration::from_secs(10));
    assert_eq!(gone, Err(RelayError::ConnectionTerminated));
    hang_up.join().unwrap();
}

fn target() -> TargetKey {
    TargetKey::new(PrivateKey::generate())
}

fn client_config(target: &TargetKey) -> PublicConfig {
    PublicConfig::from_configs(&target.configs()).unwrap()
}

#[test]
fn a_query_and_its_response_round_trip() {
    let target = target();
    let config = client_config(&target);
    let query =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x00\x00\x01\x00\x01";
    let (message, pending) = config.seal_query(query).unwrap();
    assert_eq!(message[0], QUERY);

    let (opened, key) = target.open_query(&message).unwrap();
    assert_eq!(*opened, query);
    let response = b"response bytes standing in for a DNS answer";
    let sealed = key.seal(response).unwrap();
    assert_eq!(sealed[0], RESPONSE);
    assert_eq!(pending.open_response(&sealed).unwrap(), response);
}

#[test]
fn plaintexts_are_padded_to_the_rfc_8467_blocks() {
    let target = target();
    let config = client_config(&target);
    let (short, _) = config.seal_query(&[1; 10]).unwrap();
    let (longer, _) = config.seal_query(&[1; 100]).unwrap();
    assert_eq!(short.len(), longer.len(), "both pad to one 128-byte block");
    let (over, _) = config.seal_query(&[1; 130]).unwrap();
    assert_eq!(over.len(), short.len() + QUERY_PADDING_BLOCK);

    let added = padding(470, RESPONSE_PADDING_BLOCK, N_T).unwrap();
    assert_eq!((470 + added) % RESPONSE_PADDING_BLOCK, 0);
    let mut padded = Vec::new();
    put_padded(&mut padded, &[7; 470], added);
    assert_eq!(plaintext_dns_len(&padded), Ok(470));
}

#[test]
fn a_message_is_sealed_with_its_own_head_in_one_buffer() {
    let target = target();
    let (query, _) = client_config(&target).seal_query(&[1; 20]).unwrap();
    assert_eq!(query.capacity(), query.len());

    let (_, key) = target.open_query(&query).unwrap();
    let (secret, aead_nonce) = (key.key.clone(), key.aead_nonce);
    let sealed = key.seal(&[2; 30]).unwrap();
    assert_eq!(sealed.capacity(), sealed.len());
    let (nonce, rest) = sealed[3..].split_at(RESPONSE_NONCE_LEN);
    let aad = [&[2, 0, 16], nonce].concat();
    assert_eq!(
        usize::from(rest[0]) << 8 | usize::from(rest[1]),
        rest.len() - 2
    );
    let plaintext = hpke::open(&secret, &aead_nonce, &aad, &rest[2..]).unwrap();
    assert_eq!(plaintext.len(), 4 + RESPONSE_PADDING_BLOCK);
    assert_eq!(plaintext[..32], [&[0, 30][..], &[2; 30]].concat());
    assert_eq!(plaintext[32..34], 438u16.to_be_bytes());
}

#[test]
fn padding_never_outgrows_the_length_field() {
    let target = target();
    let largest = vec![1; usize::from(u16::MAX) - 4 - N_T];
    let (message, _) = client_config(&target).seal_query(&[1; 20]).unwrap();
    let (_, key) = target.open_query(&message).unwrap();
    let sealed = key.seal(&largest).unwrap();
    assert_eq!(
        sealed.len(),
        1 + 2 + RESPONSE_NONCE_LEN + 2 + usize::from(u16::MAX)
    );
    assert_eq!(
        padding(largest.len() + 1, RESPONSE_PADDING_BLOCK, N_T),
        Err(OdohError::TooLong)
    );
    assert_eq!(
        client_config(&target)
            .seal_query(&vec![1; usize::from(u16::MAX) - 4 - N_T])
            .err(),
        Some(OdohError::TooLong),
        "the query's encrypted field also carries the encapsulated key"
    );
}

#[test]
fn config_publishes_the_key_and_its_id() {
    let target = target();
    let configs = target.configs();
    // ObliviousDoHConfigs: version 1, length, contents { 0x20, 1, 1, public_key }.
    assert_eq!(&configs[..2], &((configs.len() - 2) as u16).to_be_bytes());
    assert_eq!(&configs[2..4], &[0, 1]);
    assert_eq!(&configs[6..12], &[0, 0x20, 0, 1, 0, 1]);
    assert_eq!(&configs[14..], &target.public_key());

    let parsed = client_config(&target);
    assert_eq!(parsed.public_key, target.public_key());
    assert_eq!(parsed.key_id, target.config.key_id);
    let mut expected_id = [0u8; N_H];
    hpke::expand(
        &hpke::extract(b"", &configs[6..]),
        b"odoh key id",
        &mut expected_id,
    )
    .unwrap();
    assert_eq!(
        parsed.key_id, expected_id,
        "Expand(Extract(\"\", contents))"
    );
}

#[test]
fn unsupported_configs_are_skipped_for_a_supported_one() {
    let target = target();
    let supported = &target.configs()[2..];
    let mut list = Vec::new();
    list.extend_from_slice(&[0, 2, 0, 3, 9, 9, 9]);
    // Version 1 with a P-256 KEM.
    let p256 = [0, 0x10, 0, 1, 0, 1, 0, 2, 4, 4];
    let mut config = vec![0, 1];
    put_u16_len(&mut config, &p256);
    list.extend_from_slice(&config);
    list.extend_from_slice(supported);
    let mut configs = Vec::new();
    put_u16_len(&mut configs, &list);
    let parsed = PublicConfig::from_configs(&configs).unwrap();
    assert_eq!(parsed.public_key, target.public_key());

    let mut only_unknown = Vec::new();
    put_u16_len(&mut only_unknown, &[0, 2, 0, 3, 9, 9, 9]);
    assert_eq!(
        PublicConfig::from_configs(&only_unknown),
        Err(OdohError::NoSupportedConfig)
    );
    assert_eq!(
        PublicConfig::from_configs(&[0, 0]),
        Err(OdohError::Malformed)
    );
    let mut trailing = target.configs();
    trailing.push(0);
    assert_eq!(
        PublicConfig::from_configs(&trailing),
        Err(OdohError::Malformed)
    );
}

#[test]
fn a_query_for_another_key_is_unknown_not_malformed() {
    let target = target();
    let other = TargetKey::new(PrivateKey::generate());
    let (message, _) = client_config(&other).seal_query(&[1; 20]).unwrap();
    assert!(matches!(
        target.open_query(&message),
        Err(OdohError::UnknownKey)
    ));
}

#[test]
fn tampering_and_wrong_types_are_rejected() {
    let target = target();
    let config = client_config(&target);
    let (message, pending) = config.seal_query(&[1; 20]).unwrap();

    let mut flipped = message.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert!(matches!(
        target.open_query(&flipped),
        Err(OdohError::Decrypt)
    ));

    let mut as_response = message.clone();
    as_response[0] = RESPONSE;
    assert!(matches!(
        target.open_query(&as_response),
        Err(OdohError::Malformed)
    ));

    let mut trailing = message.clone();
    trailing.push(0);
    assert!(matches!(
        target.open_query(&trailing),
        Err(OdohError::Malformed)
    ));
    assert!(matches!(
        target.open_query(&message[..message.len() - 1]),
        Err(OdohError::Malformed)
    ));

    let (_, key) = target.open_query(&message).unwrap();
    let response = key.seal(&[2; 30]).unwrap();
    let mut bad_response = response.clone();
    bad_response[5] ^= 1;
    assert_eq!(
        pending.open_response(&bad_response),
        Err(OdohError::Decrypt),
        "the response nonce is authenticated"
    );
    assert_eq!(
        pending.open_response(&message),
        Err(OdohError::Malformed),
        "a query is not a response"
    );
    assert_eq!(pending.open_response(&response).unwrap(), vec![2; 30]);
}

#[test]
fn nonzero_padding_is_a_decryption_failure() {
    let mut plaintext = Vec::new();
    put_padded(&mut plaintext, &[1; 3], 125);
    *plaintext.last_mut().unwrap() = 1;
    assert_eq!(plaintext_dns_len(&plaintext), Err(OdohError::Decrypt));
    assert_eq!(
        padding(0, QUERY_PADDING_BLOCK, N_ENC + N_T),
        Err(OdohError::Malformed)
    );
}

#[test]
fn each_response_draws_a_fresh_nonce() {
    let target = target();
    let config = client_config(&target);
    let (message, pending) = config.seal_query(&[1; 20]).unwrap();
    let [first, second] = [(); 2].map(|()| {
        let (_, key) = target.open_query(&message).unwrap();
        key.seal(&[3; 10]).unwrap()
    });
    assert_ne!(first, second);
    assert_eq!(pending.open_response(&first).unwrap(), vec![3; 10]);
    assert_eq!(pending.open_response(&second).unwrap(), vec![3; 10]);
}
