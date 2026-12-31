use super::*;
use onetdns_config::Config;
use onetdns_forward::odoh::{PublicConfig, Relay};
use onetdns_forward::ohttp::KeyConfig;
use onetdns_http2::bhttp::{Control, Message as Bhttp};
use onetdns_proto::{Name, RecordType};
use onetdns_tls::hpke::PrivateKey;

use super::relay::TargetLookup;

const PEER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 9);

impl ObliviousDoh {
    pub(crate) fn relaying_by(relay: Relay) -> Self {
        Self {
            target: None,
            gateway: None,
            odoh_targets: Vec::new(),
            ohttp_relays: Vec::new(),
            forwarder: Arc::new(Forwarder {
                lookup: TargetLookup::fixed(Config::default()),
                relay,
            }),
        }
    }

    pub(crate) fn proxy(relay: Relay, targets: &[&str]) -> Self {
        let targets = targets.iter().map(|url| Destination::new(url).unwrap());
        Self {
            odoh_targets: targets.collect(),
            ..Self::relaying_by(relay)
        }
    }

    pub(crate) fn target(key: TargetKey) -> Self {
        Self {
            target: Some(key),
            ..Self::relaying_by(Relay::default())
        }
    }

    pub(crate) fn gateway(key: GatewayKey) -> Self {
        Self {
            gateway: Some(key),
            ..Self::relaying_by(Relay::default())
        }
    }
}

fn relays_at(path: &str) -> ObliviousDoh {
    let gateway = Destination::new("https://gateway.example/q").unwrap();
    ObliviousDoh {
        ohttp_relays: vec![(path.to_string(), gateway)],
        ..ObliviousDoh::relaying_by(Relay::default())
    }
}

fn text(response: AppResponse<'_>) -> String {
    String::from_utf8_lossy(&response.into_http1()).into_owned()
}

fn told(service: &ObliviousDoh, request: Oblivious<'_>) -> &'static str {
    let (relayed, response) = match service.route(request) {
        Route::Open(_) => return "opened",
        Route::Relay(_, ObliviousMedia::Odoh, _) => return "relayed to a target",
        Route::Relay(_, ObliviousMedia::Ohttp, _) => return "relayed to a gateway",
        Route::Here(response) => {
            let text = text(response);
            (text.contains("proxy-status: OnetDNS; error="), text)
        }
    };
    let status = response.split(' ').nth(1).unwrap();
    let statuses = ["200", "400", "403", "404", "415"];
    let status = statuses.into_iter().find(|known| *known == status);
    match (status.expect("모르는 상태입니다"), relayed) {
        ("400", true) => "400 of a proxy",
        ("403", true) => "403 of a proxy",
        (status, _) => status,
    }
}

#[test]
fn a_request_is_answered_by_the_service_it_names() {
    let target = ObliviousDoh::target(TargetKey::new(PrivateKey::generate()));
    let proxy = ObliviousDoh::proxy(Relay::default(), &["https://odoh.example/q"]);
    let gateway = ObliviousDoh::gateway(GatewayKey::new(PrivateKey::generate()));
    let relays = relays_at("/relay");
    let to = |host: &str| Oblivious::OdohProxied {
        host: host.to_string(),
        path: "/q".to_string(),
        message: b"sealed",
    };
    let at = |path| Oblivious::OhttpRelayed {
        path,
        message: b"sealed",
    };
    for (service, expected) in [
        (
            &target,
            [
                "200",
                "404",
                "opened",
                "403 of a proxy",
                "403 of a proxy",
                "415",
                "415",
                "415",
            ],
        ),
        (
            &proxy,
            [
                "404",
                "404",
                "400 of a proxy",
                "relayed to a target",
                "403 of a proxy",
                "415",
                "415",
                "415",
            ],
        ),
        (
            &gateway,
            ["404", "200", "415", "415", "415", "opened", "404", "404"],
        ),
        (
            &relays,
            [
                "404",
                "404",
                "415",
                "415",
                "415",
                "404",
                "relayed to a gateway",
                "404",
            ],
        ),
    ] {
        let requests = [
            Oblivious::OdohConfigs,
            Oblivious::OhttpKeys,
            Oblivious::Odoh(b"sealed"),
            to("odoh.example"),
            to("elsewhere.example"),
            Oblivious::Ohttp(b"sealed"),
            at(b"/relay"),
            at(b"/other"),
        ];
        assert_eq!(requests.map(|request| told(service, request)), expected);
        assert!(service.serves());
    }
    assert!(!ObliviousDoh::relaying_by(Relay::default()).serves());
}

#[test]
fn proxy_targets_match_by_host_port_and_exact_path() {
    let proxy = ObliviousDoh::proxy(
        Relay::default(),
        &[
            "https://Odoh.Example/dns-query",
            "https://192.0.2.1:8443/q#odoh.example",
            "https://[2001:db8::1]/q",
        ],
    );
    let found = |host: &str, path: &str| {
        let to = proxy.proxies_to(host, path)?;
        proxy.odoh_targets.iter().position(|at| Arc::ptr_eq(at, to))
    };
    assert_eq!(found("odoh.example", "/dns-query"), Some(0));
    assert_eq!(found("ODOH.EXAMPLE:443", "/dns-query"), Some(0));
    assert_eq!(found("192.0.2.1:8443", "/q"), Some(1));
    assert_eq!(found("[2001:db8::1]", "/q"), Some(2));
    assert_eq!(found("[2001:db8::1]:443", "/q"), Some(2));
    for (host, path) in [
        ("odoh.example:8443", "/dns-query"),
        ("odoh.example", "/dns-query/"),
        ("odoh.example", "/DNS-QUERY"),
        ("other.example", "/dns-query"),
        ("192.0.2.1", "/q"),
        ("[2001:db8::1", "/q"),
        ("odoh.example:0", "/dns-query"),
    ] {
        assert_eq!(found(host, path), None, "{host} {path}");
    }
}

#[test]
fn only_standard_queries_are_asked_for_a_client_behind_a_proxy() {
    let query = Message::query(7, Name::from_str("zone.test").unwrap(), RecordType::SOA);
    assert_eq!(refused_unless_query(&query.try_encode().unwrap()), None);
    for opcode in [1, 2, 4, 5] {
        let mut other = query.clone();
        other.header.opcode = opcode;
        let wire = other.try_encode().unwrap();
        let refused = refused_unless_query(&wire).expect("프록시 주소로 권한을 얻습니다");
        let refused = Message::parse(&refused.unwrap()).unwrap();
        assert_eq!(refused.header.id, 7);
        assert_eq!(refused.header.rcode, ResponseCode::Refused.0, "{opcode}");
        let cut = &wire[..wire.len() - 1];
        assert_eq!(refused_unless_query(cut), Some(Err("400")), "{opcode}");
    }
}

#[test]
fn a_message_for_another_key_is_told_from_a_malformed_one() {
    let peer = SocketAddr::from((PEER, 4000));
    let gateways = [(); 2].map(|()| GatewayKey::new(PrivateKey::generate()));
    let targets = [(); 2].map(|()| TargetKey::new(PrivateKey::generate()));
    let config = KeyConfig::from_keys(gateways[1].keys()).unwrap();
    let (to_other_gateway, _) = config.encapsulate(b"request").unwrap();
    let config = PublicConfig::from_configs(&targets[1].configs()).unwrap();
    let (to_other_target, _) = config.seal_query(b"query").unwrap();
    for (sealed, status) in [
        (Sealed::Ohttp(&gateways[0], b"cut"), "400"),
        (Sealed::Ohttp(&gateways[0], &to_other_gateway), "422"),
        (Sealed::Odoh(&targets[0], b"cut"), "400"),
        (Sealed::Odoh(&targets[0], &to_other_target), "401"),
    ] {
        let Err(refused) = sealed.open("/dns-query", peer) else {
            panic!("다른 키로 봉한 메시지를 열었습니다");
        };
        assert_eq!(text(refused).split(' ').nth(1), Some(status));
    }
}

#[test]
fn a_gateway_says_inside_the_encapsulation_what_a_target_says_outside() {
    let peer = SocketAddr::from((PEER, 4000));
    let query = Message::query(7, Name::from_str("zone.test").unwrap(), RecordType::A);
    let dns = query.try_encode().unwrap();

    let gateway = GatewayKey::new(PrivateKey::generate());
    let through_gateway = |path: &[u8], seal: Option<Result<&[u8], &'static str>>| {
        let request = Bhttp {
            control: Control::Request {
                method: b"POST".to_vec(),
                scheme: b"https".to_vec(),
                authority: Vec::new(),
                path: path.to_vec(),
            },
            fields: [(&b"content-type"[..], &b"application/dns-message"[..])]
                .into_iter()
                .collect(),
            content: dns.clone(),
        }
        .encode(1);
        let config = KeyConfig::from_keys(gateway.keys()).unwrap();
        let (message, client) = config.encapsulate(&request).unwrap();
        let response = match Sealed::Ohttp(&gateway, &message).open("/dns-query", peer) {
            Ok(opened) => {
                assert_eq!(*opened.query, dns);
                opened
                    .answer
                    .seal(seal.expect("열리지 않아야 합니다"), peer)
            }
            Err(refused) => refused,
        };
        let response = response.into_http1();
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        let body = response.windows(4).position(|at| at == b"\r\n\r\n");
        let sealed = &response[body.unwrap() + 4..];
        Bhttp::decode(&client.open_response(sealed).unwrap()).unwrap()
    };
    let answered = through_gateway(b"/dns-query", Some(Ok(b"answer")));
    assert_eq!(answered.control, Control::Response(200));
    assert_eq!(answered.content, b"answer");
    let refused = through_gateway(b"/dns-query", Some(Err("429")));
    assert_eq!(refused.control, Control::Response(429));
    let elsewhere = through_gateway(b"/other", None);
    assert_eq!(elsewhere.control, Control::Response(404));

    let target = TargetKey::new(PrivateKey::generate());
    let config = PublicConfig::from_configs(&target.configs()).unwrap();
    let (message, _) = config.seal_query(&dns).unwrap();
    let opened = |message: &[u8]| Sealed::Odoh(&target, message).open("/dns-query", peer);
    let Ok(Opened { query, answer }) = opened(&message) else {
        panic!("대상이 자기 키로 봉한 질의를 열지 못했습니다");
    };
    assert_eq!(*query, dns);
    let refused = text(answer.seal(Err("429"), peer));
    assert!(refused.starts_with("HTTP/1.1 429 "), "{refused}");
    let Err(damaged) = opened(&message[..message.len() - 1]) else {
        panic!("잘린 메시지를 열었습니다");
    };
    let damaged = text(damaged);
    assert!(damaged.starts_with("HTTP/1.1 400 "), "{damaged}");
}
