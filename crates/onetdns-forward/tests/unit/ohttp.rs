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
/// RFC 9458 appendix A, whose key configuration also lists ChaCha20Poly1305; this gateway
/// lists AES-128-GCM alone.
fn the_rfc_example_decapsulates_and_encapsulates() {
    let key = vector_key();
    assert_eq!(
        key.keys,
        hex("0029 01 0020 31e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e798155 0004 0001 0001")
    );
    let opened = key.open_request(&hex(VECTOR_REQUEST)).unwrap();
    assert_eq!(
        opened.request(),
        hex("00034745540568747470730b6578616d706c652e636f6d012f")
    );
    let nonce = hex("c789e7151fcba46158ca84b04464910d").try_into().unwrap();
    assert_eq!(
        opened.seal_response_with(nonce, &hex("0140c8")).unwrap(),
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
    let (encapsulated, pending) = config.encapsulate(b"request").unwrap();
    let opened = key.open_request(&encapsulated).unwrap();
    assert_eq!(opened.request(), b"request");
    let response = opened.seal_response(b"response").unwrap();
    assert_eq!(*pending.open_response(&response).unwrap(), b"response");
    assert!(pending
        .open_response(&response[..RESPONSE_NONCE_LEN - 1])
        .is_err());
}

#[test]
/// The client takes the first configuration it can use and skips the others whole.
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

    use onetdns_core::{MutexExt, Uptime};
    use onetdns_http2::{bhttp, DohAnswer, GatewayReply, ObliviousHttp, ObliviousReply};
    use onetdns_proto::{Name, RData, Record, RecordType};
    use onetdns_tls::{server_handshake, TlsStream};

    use crate::odoh::{refresh_due, Relay, Relayed, REFETCH_AFTER_UNKNOWN_KEY};
    use crate::testing::tls::server_config;

    /// Relay and gateway in one server: the relay passes requests to its own address, as a
    /// real relay would to another host.
    struct RelayAndGateway {
        key: Mutex<GatewayKey>,
        addr: SocketAddr,
        relay: Relay,
        key_fetches: AtomicUsize,
        relayed: AtomicUsize,
        authorities: Mutex<Vec<Vec<u8>>>,
    }

    impl ObliviousHttp for RelayAndGateway {
        fn keys(&self) -> Option<Vec<u8>> {
            self.key_fetches.fetch_add(1, Ordering::Relaxed);
            Some(self.key.lock_recover().keys().to_vec())
        }

        fn answer(&self, encapsulated: &[u8]) -> Option<GatewayReply> {
            let Ok(opened) = self.key.lock_recover().open_request(encapsulated) else {
                return Some(GatewayReply::Status("422"));
            };
            if let Ok(bhttp::Message {
                control: bhttp::Control::Request { authority, .. },
                ..
            }) = bhttp::Message::decode(opened.request())
            {
                self.authorities.lock_recover().push(authority);
            }
            let query = bhttp::doh_query(opened.request(), "/dns-query").unwrap();
            let request = Message::parse(&query).unwrap();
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
            let response = bhttp::doh_response(Ok(DohAnswer { body, max_age: 60 }));
            Some(GatewayReply::Response(
                opened.seal_response(&response).unwrap(),
            ))
        }

        fn relays(&self, path: &[u8]) -> bool {
            path == b"/relay"
        }

        fn relay(&self, _: &[u8], encapsulated: &[u8]) -> ObliviousReply {
            self.relayed.fetch_add(1, Ordering::Relaxed);
            match self.relay.send(
                self.addr,
                "dns.test",
                onetdns_http2::OHTTP_GATEWAY_PATH,
                encapsulated,
                ObliviousMedia::Ohttp,
                Duration::from_secs(5),
            ) {
                Ok(Relayed::Message(message)) => ObliviousReply::Message(message),
                Ok(Relayed::Status(status)) => ObliviousReply::TargetStatus(status),
                Err(error) => ObliviousReply::ProxyError {
                    status: "502",
                    error: error.proxy_status(),
                },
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
        });
        let shared = server.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut tcp) = stream else { continue };
                let (tls, server) = (tls.clone(), shared.clone());
                thread::spawn(move || {
                    let Ok(conn) = server_handshake(&mut tcp, &tls) else {
                        return;
                    };
                    let mut stream = TlsStream::new(conn, tcp);
                    let _ = onetdns_http2::serve_doh_with_deadline_reset(
                        &mut stream,
                        "/dns-query",
                        |_, _| Err("404"),
                        |_| {},
                        &AtomicBool::new(false),
                        None,
                        Some(&*server as &dyn ObliviousHttp),
                    );
                });
            }
        });
        (server, trust)
    }

    #[test]
    /// The query reaches the gateway only through the relay. The gateway's keys are fetched by
    /// the first query, and after a 4xx only by the background refresh.
    fn queries_go_through_the_relay_and_follow_a_key_change() {
        let (server, trust) = serve();
        let target_host = format!("dns.test:{}", server.addr.port());
        let upstream = crate::upstream::Upstream::ohttp(
            server.addr,
            "dns.test",
            "/relay",
            target_host.clone(),
            "/dns-query",
            "dns.test",
            server.addr,
        );
        let ask = |id: u16| {
            let request = Message::query(id, Name::from_str("page.test").unwrap(), RecordType::A);
            let wire = request.try_encode().unwrap();
            crate::upstream::exchange_one(
                &upstream,
                &wire,
                id,
                &request,
                Duration::from_secs(5),
                &trust,
            )
        };

        for id in [1, 2] {
            let answer = ask(id).unwrap();
            assert_eq!(
                answer.header.id, 0,
                "sent with ID 0 like DoH; the caller restores it"
            );
            assert!(matches!(
                answer.answers[0].rdata,
                RData::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 7)
            ));
        }
        assert_eq!(server.key_fetches.load(Ordering::Relaxed), 1);
        assert_eq!(server.authorities.lock_recover()[0], target_host.as_bytes());

        *server.key.lock_recover() = GatewayKey::new(PrivateKey::generate());
        assert!(ask(3).is_err(), "the 422 fails the query");
        assert_eq!(
            server.key_fetches.load(Ordering::Relaxed),
            1,
            "a fetch right after the 422 would tie this server's address to the query"
        );
        refresh_due(
            Uptime::now() + REFETCH_AFTER_UNKNOWN_KEY.1,
            Some(server.addr),
        );
        assert_eq!(server.key_fetches.load(Ordering::Relaxed), 2);
        ask(4).expect("the refreshed keys carry the new one");
        assert_eq!(server.relayed.load(Ordering::Relaxed), 4);
    }
}
