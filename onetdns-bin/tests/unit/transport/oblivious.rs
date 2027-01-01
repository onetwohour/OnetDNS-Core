use super::*;

use onetdns_config::{Config, OhttpRelay};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_forward::odoh::PublicConfig;
use onetdns_forward::ohttp::KeyConfig;
use onetdns_proto::{Name, RecordType};
use onetdns_tls::hpke::PrivateKey;
use onetdns_tls::TrustStore;

use crate::transport::testing::{answer_in_bhttp, doh_in_bhttp};
use crate::CONFIG_FILE_NAME;

const PEER: std::net::Ipv4Addr = std::net::Ipv4Addr::new(192, 0, 2, 9);

impl ObliviousDoh {
    pub(crate) fn target(key: TargetKey) -> Self {
        Self {
            target: Some(key),
            ..Self::default()
        }
    }

    pub(crate) fn gateway(key: GatewayKey) -> Self {
        Self {
            gateway: Some(key),
            ..Self::default()
        }
    }
}

fn text(response: AppResponse<'_>) -> String {
    String::from_utf8_lossy(&http1(response)).into_owned()
}

fn http1(response: AppResponse<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    response.write_http1(&mut out);
    out
}

fn told(service: &ObliviousDoh, relays: &Relays, request: Oblivious<'_>) -> &'static str {
    let (relayed, response) = match service.route(relays, &request) {
        Route::Open(_) => return "opened",
        Route::Relay(relay) => {
            assert_eq!(relay.message, b"sealed");
            return match relay.to {
                RelayTo::Target { host, path } => {
                    assert_eq!((host, path), ("odoh.example", "/q"));
                    "for a target"
                }
                RelayTo::GatewayOf { relay } => {
                    assert_eq!(relay, b"/relay");
                    "for a gateway"
                }
            };
        }
        Route::Here(response) => {
            let text = text(response);
            (text.contains("proxy-status: OnetDNS; error="), text)
        }
    };
    let status = response.split(' ').nth(1).unwrap();
    let statuses = ["200", "400", "404", "415"];
    let status = statuses.into_iter().find(|known| *known == status);
    match (status.expect("모르는 상태입니다"), relayed) {
        ("400", true) => "400 of a proxy",
        (status, _) => status,
    }
}

#[test]
fn a_request_goes_to_the_service_it_names() {
    let nothing = ObliviousDoh::default();
    let target = ObliviousDoh::target(TargetKey::new(PrivateKey::generate()));
    let gateway = ObliviousDoh::gateway(GatewayKey::new(PrivateKey::generate()));
    let relays = |cfg: &Config| Relays::new(cfg, TrustStore::system);
    let none = relays(&Config::default());
    let proxy = relays(&Config {
        odoh_proxy_targets: vec!["https://odoh.example/q".into()],
        ..Config::default()
    });
    let relay = relays(&Config {
        ohttp_relays: vec![OhttpRelay {
            path: "/relay".into(),
            gateway: "https://gateway.example/q".into(),
        }],
        ..Config::default()
    });
    for (service, relays, expected) in [
        (&nothing, &none, ["404", "404", "415", "415", "415", "415"]),
        (
            &target,
            &none,
            ["200", "404", "opened", "for a target", "415", "415"],
        ),
        (
            &nothing,
            &proxy,
            ["404", "404", "400 of a proxy", "for a target", "415", "415"],
        ),
        (
            &gateway,
            &none,
            ["404", "200", "415", "415", "opened", "for a gateway"],
        ),
        (
            &nothing,
            &relay,
            ["404", "404", "415", "415", "404", "for a gateway"],
        ),
    ] {
        let requests = [
            Oblivious::OdohConfigs,
            Oblivious::OhttpKeys,
            Oblivious::Odoh(b"sealed"),
            Oblivious::OdohProxied {
                host: "odoh.example".into(),
                path: "/q".into(),
                message: b"sealed",
            },
            Oblivious::Ohttp(b"sealed"),
            Oblivious::OhttpRelayed {
                path: b"/relay",
                message: b"sealed",
            },
        ];
        let told = requests.map(|request| told(service, relays, request));
        assert_eq!(told, expected);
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
    let request = doh_in_bhttp(b"POST", b"/dns-query", b"query");
    let (to_other_gateway, _) = config.encapsulate(&request).unwrap();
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
        let request = doh_in_bhttp(b"POST", path, &dns);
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
        let response = http1(response);
        assert!(response.starts_with(b"HTTP/1.1 200 "));
        let body = response.windows(4).position(|at| at == b"\r\n\r\n");
        let sealed = &response[body.unwrap() + 4..];
        answer_in_bhttp(&client, sealed)
    };
    let answered = through_gateway(b"/dns-query", Some(Ok(b"answer")));
    assert_eq!(answered, (200, b"answer".to_vec()));
    let refused = through_gateway(b"/dns-query", Some(Err("429")));
    assert_eq!(refused.0, 429);
    let elsewhere = through_gateway(b"/other", None);
    assert_eq!(elsewhere.0, 404);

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

#[test]
fn the_target_and_the_gateway_each_keep_a_key_of_their_own() {
    let dir = ScratchDir::new();
    let config_path = dir.join(CONFIG_FILE_NAME);
    let keys = || {
        let target = load_or_create_odoh_target(Some(&config_path)).unwrap();
        let gateway = load_or_create_ohttp_gateway(Some(&config_path)).unwrap();
        [target.public_key(), gateway.public_key()]
    };
    let first = keys();
    assert_ne!(first[0], first[1]);
    assert!(
        dir.join("odoh-target.key").try_exists().unwrap()
            && dir.join("ohttp-gateway.key").try_exists().unwrap()
    );
    assert_eq!(keys(), first);
}
