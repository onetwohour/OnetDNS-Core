use super::*;

fn hex(text: &str) -> Vec<u8> {
    onetdns_core::from_hex(&text.replace(' ', "")).unwrap()
}

fn vector_key() -> GatewayKey {
    let secret = hex("3c168975674b2fa8e465970b79c8dcf09f1c741626480bd4c6162fc5b6a98e1a");
    GatewayKey::with_id(PrivateKey::from_bytes(&secret.try_into().unwrap()), 1)
}

const VECTOR_REQUEST: &str = "010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e7965e7d86b83dd440b2c0185204b4d63525";

#[test]
/// RFC 9458 appendix A.
fn the_rfc_example_decapsulates_and_encapsulates() {
    let key = vector_key();
    assert_eq!(
        key.keys,
        hex("0029 01 0020 31e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e798155 0004 0001 0001")
    );
    let nonce = hex("c789e7151fcba46158ca84b04464910d").try_into().unwrap();
    let (request, response) = key.open_with(nonce, &hex(VECTOR_REQUEST)).unwrap();
    assert_eq!(
        *request,
        hex("00034745540568747470730b6578616d706c652e636f6d012f")
    );
    let example = hex("0140c8");
    let mut sealed = response.begin(example.len());
    sealed.extend_from_slice(&example);
    assert_eq!(
        response.finish(sealed),
        hex("c789e7151fcba46158ca84b04464910d86f9013e404feea014e7be4a441f234f857fbd")
    );
}

#[test]
fn requests_for_other_keys_or_damaged_ones_are_refused() {
    let key = vector_key();
    let request = hex(VECTOR_REQUEST);
    let other_id = GatewayKey::with_id(PrivateKey::from_bytes(&[7; 32]), 1);
    assert_eq!(
        other_id.open_request(&request).err(),
        Some(GatewayError::Decrypt),
        "the same ID with another key cannot decrypt"
    );
    let mut wrong_id = request.clone();
    wrong_id[0] = 2;
    assert_eq!(
        key.open_request(&wrong_id).err(),
        Some(GatewayError::UnknownKey)
    );
    let mut chacha = request.clone();
    chacha[6] = 3;
    assert_eq!(
        key.open_request(&chacha).err(),
        Some(GatewayError::UnknownKey)
    );
    let mut tampered = request.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        key.open_request(&tampered).err(),
        Some(GatewayError::Decrypt)
    );
    assert_eq!(
        key.open_request(&request[..HEADER_LEN + N_ENC + N_T - 1])
            .err(),
        Some(GatewayError::Malformed)
    );
}

#[test]
fn a_client_round_trip_carries_the_response() {
    let key = GatewayKey::new(PrivateKey::generate());
    let config = KeyConfig::from_keys(key.keys()).unwrap();
    let request = Bhttp {
        control: Control::Request {
            method: b"POST",
            scheme: b"https",
            authority: b"dns.test",
            path: b"/dns-query",
        },
        fields: Default::default(),
        content: (&b"query"[..]).into(),
    };
    let (encapsulated, pending) = config.encapsulate(&request).unwrap();
    assert_eq!(encapsulated.capacity(), encapsulated.len());
    let (opened, response) = key.open_request(&encapsulated).unwrap();
    assert_eq!(opened.len() % REQUEST_PADDING_BLOCK, 0);
    assert_eq!(Bhttp::decode(&opened), Ok(request));

    let response = response.seal(Ok((b"answer", 60)));
    assert_eq!(response.capacity(), response.len());
    let opened = pending.open_response(&response).unwrap();
    let opened = Bhttp::decode(&opened).unwrap();
    assert_eq!(opened.control, Control::Response(200));
    assert_eq!(*opened.content, *b"answer");
    assert!(pending
        .open_response(&response[..RESPONSE_NONCE_LEN - 1])
        .is_err());
}

#[test]
fn the_client_picks_a_configuration_it_supports() {
    let vector = vector_key();
    // RFC 9458 appendix A: two suites, AES-128-GCM and ChaCha20Poly1305.
    let rfc = hex("002d 01 0020 31e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e798155 0008 0001 0001 0001 0003");
    let picked = KeyConfig::from_keys(&rfc).unwrap();
    assert_eq!((picked.key_id, picked.public_key), (1, vector.public_key()));

    let p384 = hex("0006 05 0011 aabbcc");
    let chacha_only = hex("0029 02 0020 31e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e798155 0004 0001 0003");
    let ours = GatewayKey::new(PrivateKey::generate());
    let list = [&p384[..], &chacha_only, ours.keys()].concat();
    assert_eq!(
        KeyConfig::from_keys(&list).unwrap(),
        KeyConfig {
            key_id: KEY_ID,
            public_key: ours.public_key()
        }
    );

    assert_eq!(
        KeyConfig::from_keys(&[&p384[..], &chacha_only].concat()),
        None
    );
    assert_eq!(KeyConfig::from_keys(&rfc[..rfc.len() - 1]), None);
    assert_eq!(KeyConfig::from_keys(&[&rfc[..], &[0]].concat()), None);
    let odd_suites = hex("002b 03 0020 31e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e798155 0006 0001 0001 0001");
    assert_eq!(
        KeyConfig::from_keys(&[&odd_suites[..], ours.keys()].concat()),
        None,
        "one configuration encoded wrongly discards the whole list"
    );
}

mod client {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use onetdns_core::MutexExt;
    use onetdns_http2::{bhttp, AppResponse, HttpReply, Oblivious, ObliviousMedia, TestServer};
    use onetdns_proto::{Message, Name, RData, Record, RecordType};
    use onetdns_tls::{server_handshake, TlsStream};

    use crate::forwarder::Forwarder;
    use crate::odoh::{Relay, Relayed};
    use crate::testing::tls::server_config;
    use crate::upstream::{HttpServer, HttpVersion, Upstream};

    const LIMIT: Duration = Duration::from_secs(5);

    fn query(id: u16) -> Message {
        Message::query(id, Name::from_str("page.test").unwrap(), RecordType::A)
    }

    struct RelayAndGateway {
        key: Mutex<GatewayKey>,
        addr: SocketAddr,
        relay: Relay,
        key_fetches: AtomicUsize,
        relayed: AtomicUsize,
        authorities: Mutex<Vec<Vec<u8>>>,
        fails: AtomicBool,
    }

    impl RelayAndGateway {
        fn serve(&self, request: Oblivious<'_>) -> AppResponse<'static> {
            AppResponse::Http(match request {
                Oblivious::OhttpKeys => {
                    self.key_fetches.fetch_add(1, Ordering::Relaxed);
                    HttpReply::ohttp_keys(self.key.lock_recover().keys().to_vec())
                }
                Oblivious::Ohttp(message) => return self.answer(message),
                Oblivious::OhttpRelayed {
                    path: b"/relay",
                    message,
                } => self.relay(message),
                _ => return AppResponse::Status("404"),
            })
        }

        fn answer(&self, encapsulated: &[u8]) -> AppResponse<'static> {
            let opened = self.key.lock_recover().open_request(encapsulated);
            let Ok((request, key)) = opened else {
                return AppResponse::Status("422");
            };
            if let Ok(bhttp::Message {
                control: bhttp::Control::Request { authority, .. },
                ..
            }) = bhttp::Message::decode(&request)
            {
                self.authorities.lock_recover().push(authority.to_vec());
            }
            let query = bhttp::doh_query(&request, "/dns-query").unwrap();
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
            let body = answer.try_encode().unwrap();
            let answer = if self.fails.load(Ordering::Relaxed) {
                Err("502")
            } else {
                Ok((&body[..], 60))
            };
            let sealed = key.seal(answer);
            AppResponse::Http(HttpReply::sealed(ObliviousMedia::Ohttp, sealed))
        }

        fn relay(&self, encapsulated: &[u8]) -> HttpReply {
            self.relayed.fetch_add(1, Ordering::Relaxed);
            match self.relay.send(
                self.addr,
                "dns.test",
                onetdns_http2::OHTTP_GATEWAY_PATH,
                encapsulated,
                ObliviousMedia::Ohttp,
                Duration::from_secs(5),
            ) {
                Ok(Relayed::Message(message)) => HttpReply::sealed(ObliviousMedia::Ohttp, message),
                Ok(Relayed::Status(status)) => HttpReply::received_status(status),
                Err(error) => HttpReply::proxy_error("502", error.proxy_status()),
            }
        }
    }

    fn serve() -> (Arc<RelayAndGateway>, Arc<TrustStore>) {
        let (tls, trust) = server_config(b"h2");
        let tls = Arc::new(tls);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Arc::new(RelayAndGateway {
            key: Mutex::new(GatewayKey::new(PrivateKey::generate())),
            addr: listener.local_addr().unwrap(),
            relay: Relay::with_trust(trust.clone()),
            key_fetches: AtomicUsize::new(0),
            relayed: AtomicUsize::new(0),
            authorities: Mutex::new(Vec::new()),
            fails: AtomicBool::new(false),
        });
        let shared = server.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut tcp) = stream else { continue };
                let (tls, server) = (tls.clone(), shared.clone());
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

    #[test]
    fn queries_go_through_the_relay_and_follow_a_key_change() {
        let (server, trust) = serve();
        let target_host = format!("dns.test:{}", server.addr.port());
        let upstream = Upstream::ohttp(
            server.addr,
            HttpServer::new(HttpVersion::Two, "dns.test", "/relay"),
            target_host.clone(),
            "/dns-query",
            "dns.test",
            server.addr,
        );
        let lane = |upstream: &Upstream| {
            let forwarder = Forwarder::with_upstreams(vec![upstream.clone()], LIMIT);
            forwarder.with_trust(trust.clone()).on_a_lane()
        };
        let using = lane(&upstream);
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
        assert_eq!(server.key_fetches.load(Ordering::Relaxed), 1);
        assert_eq!(server.authorities.lock_recover()[0], target_host.as_bytes());

        *server.key.lock_recover() = GatewayKey::new(PrivateKey::generate());
        let refused = using.resolve(&query(3)).unwrap_err().to_string();
        assert!(
            refused.contains("422; its key may have changed"),
            "{refused}"
        );
        assert!(renewed_in() <= Duration::from_secs(300));
        assert_eq!(
            server.key_fetches.load(Ordering::Relaxed),
            1,
            "a fetch right after the 422 would tie this server's address to the query"
        );
        let using = lane(&upstream);
        using
            .resolve(&query(4))
            .expect("a key fetched anew opens the query");
        assert_eq!(server.relayed.load(Ordering::Relaxed), 4);

        server.fails.store(true, Ordering::Relaxed);
        let failed = using.resolve(&query(5)).unwrap_err().to_string();
        assert!(failed.contains("DoH status 502"), "{failed}");
    }
}
