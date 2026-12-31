use super::*;

fn client_routes(cfg: &Config) -> Result<Vec<native::ClientUpstream>, String> {
    build_client_upstream_routes(cfg, Duration::from_secs(1), |backend, _| Ok(backend.into()))
}

const DIRECT: UpstreamRoute = UpstreamRoute::Direct {
    bootstrap: Vec::new(),
    timeout: Duration::from_secs(1),
};

#[test]
fn resolved_upstream_cannot_point_back_to_listener() {
    let upstreams = vec![Upstream::doh(
        "127.0.0.1:443".parse().unwrap(),
        "dns.example",
        "/dns-query",
    )];
    assert!(ensure_not_listener(
        &upstreams,
        &["127.0.0.1:443".parse().unwrap()],
        "upstream_urls"
    )
    .is_err());
    assert!(ensure_not_listener(
        &upstreams,
        &["127.0.0.1:53".parse().unwrap()],
        "upstream_urls"
    )
    .is_ok());
    assert!(ensure_not_listener(
        &upstreams,
        &["0.0.0.0:443".parse().unwrap()],
        "upstream_urls"
    )
    .is_err());
    assert!(
        ensure_not_listener(&upstreams, &["[::]:443".parse().unwrap()], "upstream_urls").is_err()
    );

    let mapped = vec![Upstream::udp("[::ffff:127.0.0.1]:53".parse().unwrap())];
    assert!(ensure_not_listener(&mapped, &["127.0.0.1:53".parse().unwrap()], "upstreams").is_err());

    let (relay, listener) = (
        "192.0.2.1:443".parse().unwrap(),
        "127.0.0.1:443".parse().unwrap(),
    );
    let relayed = Upstream::dnscrypt(listener, "2.dnscrypt-cert.test", [0; 32], Some(relay));
    assert!(ensure_not_listener(&[relayed], &[listener], "upstream_urls").is_err());
    assert!(is_local_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
    assert!(is_local_ip("::ffff:127.0.0.1".parse().unwrap()));
}

#[test]
fn native_upstreams_mixes_all_transports() {
    let plain = vec!["9.9.9.9".parse().unwrap()];
    let urls = vec![
        "tls://1.1.1.1#cloudflare-dns.com".to_string(),
        "tcp://8.8.8.8".to_string(),
        "https://8.8.4.4/dns-query#dns.google".to_string(),
        "quic://1.0.0.1#cloudflare-dns.com".to_string(),
        "h3://8.8.8.8/dns-query#dns.google".to_string(),
    ];
    let ups = native_upstreams(&plain, &urls, &DIRECT);
    assert_eq!(ups.len(), 6, "평문1 + tls + tcp + doh + doq + doh3");
    assert_eq!(ups[0].transport, Transport::Udp);
    assert_eq!(
        ups[1].transport,
        Transport::Dot {
            server_name: "cloudflare-dns.com".into()
        }
    );
    assert_eq!(ups[2].transport, Transport::Tcp);
    assert_eq!(
        ups[3].transport,
        Transport::Doh(HttpServer::new(
            HttpVersion::Two,
            "dns.google",
            "/dns-query"
        ))
    );
    assert_eq!(
        ups[4].transport,
        Transport::Doq {
            server_name: "cloudflare-dns.com".into()
        }
    );
    assert_eq!(
        ups[4].endpoint,
        Endpoint::Direct("1.0.0.1:853".parse().unwrap())
    );
    assert_eq!(
        ups[5].transport,
        Transport::Doh(HttpServer::new(
            HttpVersion::Three,
            "dns.google",
            "/dns-query"
        ))
    );
    assert_eq!(
        ups[5].endpoint,
        Endpoint::Direct("8.8.8.8:443".parse().unwrap())
    );
}

#[test]
fn ohttp_upstreams_carry_the_relay_and_the_gateway() {
    let up = parse_native_upstream(
        "ohttp://192.0.2.1/relay?targethost=[2001:db8::2]:8443&targetpath=/dns-query#relay.example",
        &DIRECT,
    )
    .unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("192.0.2.1:443".parse().unwrap())
    );
    assert_eq!(
        up.transport,
        Transport::Ohttp {
            relay: HttpServer::new(HttpVersion::Two, "relay.example", "/relay"),
            target_host: "[2001:db8::2]:8443".into(),
            target_path: "/dns-query".into(),
            target_name: "2001:db8::2".into(),
            target_addr: "[2001:db8::2]:8443".parse().unwrap(),
        }
    );
    assert!(url_uses_hostname(
        "ohttp://192.0.2.1/r?targethost=gateway.example&targetpath=/q"
    ));

    let looping = parse_native_upstream(
        "ohttp://192.0.2.1/r?targethost=127.0.0.1:8443&targetpath=/q",
        &DIRECT,
    )
    .unwrap();
    assert!(
        ensure_not_listener(
            &[looping],
            &["127.0.0.1:8443".parse().unwrap()],
            "upstream_urls"
        )
        .is_err(),
        "a gateway on this server's DoH listener would loop"
    );
}

#[test]
fn an_oblivious_scheme_says_how_to_reach_the_relay() {
    let to = "192.0.2.1/p?targethost=198.51.100.2&targetpath=/q#relay.example";
    for (scheme, version) in [
        ("odoh", HttpVersion::Two),
        ("odoh+h3", HttpVersion::Three),
        ("ODoH+H3", HttpVersion::Three),
        ("ohttp", HttpVersion::Two),
        ("ohttp+h3", HttpVersion::Three),
    ] {
        let up = parse_native_upstream(&format!("{scheme}://{to}"), &DIRECT).unwrap();
        let (Transport::Odoh {
            proxy: server,
            target_addr,
            ..
        }
        | Transport::Ohttp {
            relay: server,
            target_addr,
            ..
        }) = &up.transport
        else {
            panic!("{scheme}: {:?}", up.transport);
        };
        assert_eq!(server.version, version, "{scheme}");
        assert_eq!(target_addr.to_string(), "198.51.100.2:443", "{scheme}");
        let shown = format!("{}://", scheme.to_ascii_lowercase());
        assert!(up.label().starts_with(&shown), "{}", up.label());
        let at = Endpoint::Direct("192.0.2.1:443".parse().unwrap());
        assert_eq!(up.endpoint, at, "{scheme}");
    }
}

#[test]
fn odoh_upstreams_carry_the_proxy_and_the_target() {
    let up = parse_native_upstream(
        "odoh://192.0.2.1/proxy?targethost=198.51.100.2:8443&targetpath=/dns-query#proxy.example",
        &DIRECT,
    )
    .unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("192.0.2.1:443".parse().unwrap())
    );
    let proxy = UpstreamRoute::Socks5(Arc::new(Socks5Proxy::new(
        "127.0.0.1:9050".parse().unwrap(),
    )));
    assert!(
        parse_native_upstream(
            "odoh://192.0.2.1/p?targethost=198.51.100.2&targetpath=/q",
            &proxy
        )
        .is_none(),
        "ODoH 는 SOCKS5 프록시를 거치지 않습니다"
    );
    assert_eq!(
        up.transport,
        Transport::Odoh {
            proxy: HttpServer::new(
                HttpVersion::Two,
                "proxy.example",
                "/proxy?targethost=198.51.100.2%3A8443&targetpath=%2Fdns-query"
            ),
            target_name: "198.51.100.2".into(),
            target_addr: "198.51.100.2:8443".parse().unwrap(),
        }
    );

    let named_target = "odoh://192.0.2.1/p?targethost=odoh.example&targetpath=/q";
    assert!(
        parse_native_upstream(named_target, &DIRECT).is_none(),
        "a target name needs bootstrap"
    );
    assert!(url_uses_hostname(named_target));
    assert!(!url_uses_hostname(
        "odoh://192.0.2.1/p?targethost=198.51.100.2&targetpath=/q"
    ));

    let looping = parse_native_upstream(
        "odoh://192.0.2.1/p?targethost=127.0.0.1:8443&targetpath=/q",
        &DIRECT,
    )
    .unwrap();
    assert!(
        ensure_not_listener(
            &[looping],
            &["127.0.0.1:8443".parse().unwrap()],
            "upstream_urls"
        )
        .is_err(),
        "a target on this server's DoH listener would loop"
    );
}

#[test]
fn hostname_upstream_needs_bootstrap_but_ip_literal_does_not() {
    assert!(parse_native_upstream("h3://cloudflare-dns.com/dns-query", &DIRECT).is_none());
    assert!(url_uses_hostname("h3://cloudflare-dns.com/dns-query"));

    let up = parse_native_upstream("h3://1.1.1.1/dns-query#cloudflare-dns.com", &DIRECT).unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("1.1.1.1:443".parse().unwrap())
    );
    assert_eq!(
        up.transport,
        Transport::Doh(HttpServer::new(
            HttpVersion::Three,
            "cloudflare-dns.com",
            "/dns-query"
        ))
    );
    assert!(!url_uses_hostname(
        "h3://1.1.1.1/dns-query#cloudflare-dns.com"
    ));
    assert!(!url_uses_hostname("tls://9.9.9.9:853"));
    assert!(!url_uses_hostname("udp://[2606:4700:4700::1111]:53"));
}

#[test]
fn parses_doh_defaults_and_overrides() {
    let up = parse_native_upstream("https://1.1.1.1", &DIRECT).unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("1.1.1.1:443".parse().unwrap())
    );
    assert_eq!(
        up.transport,
        Transport::Doh(HttpServer::new(HttpVersion::Two, "1.1.1.1", "/dns-query"))
    );

    let up = parse_native_upstream("https://9.9.9.9:8443/resolve#dns.quad9.net", &DIRECT).unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("9.9.9.9:8443".parse().unwrap())
    );
    assert_eq!(
        up.transport,
        Transport::Doh(HttpServer::new(
            HttpVersion::Two,
            "dns.quad9.net",
            "/resolve"
        ))
    );
}

#[test]
fn parses_doq_and_doh3() {
    let up = parse_native_upstream("quic://1.1.1.1", &DIRECT).unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("1.1.1.1:853".parse().unwrap())
    );
    assert_eq!(
        up.transport,
        Transport::Doq {
            server_name: "1.1.1.1".into()
        }
    );

    let up = parse_native_upstream("h3://1.1.1.1#cloudflare-dns.com", &DIRECT).unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("1.1.1.1:443".parse().unwrap())
    );
    assert_eq!(
        up.transport,
        Transport::Doh(HttpServer::new(
            HttpVersion::Three,
            "cloudflare-dns.com",
            "/dns-query"
        ))
    );
}

#[test]
fn servers_to_upstreams_ip_and_tls() {
    let ups = servers_to_upstreams(
        &[
            "1.0.0.1".to_string(),
            "tls://9.9.9.9#dns.quad9.net".to_string(),
        ],
        &DIRECT,
    );
    assert_eq!(ups.len(), 2);
    assert_eq!(ups[0].transport, Transport::Udp);
    assert_eq!(
        ups[1].endpoint,
        Endpoint::Direct("9.9.9.9:853".parse().unwrap())
    );
}

#[test]
fn a_dnscrypt_stamp_is_an_upstream_without_bootstrap() {
    let stamp = "sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20";
    assert!(!url_uses_hostname(stamp));
    let up = parse_native_upstream(stamp, &DIRECT).unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("94.140.14.14:5443".parse().unwrap())
    );
    assert!(matches!(
        &up.transport,
        Transport::Dnscrypt { provider_name, .. }
            if provider_name == "2.dnscrypt.default.ns1.adguard.com"
    ));
    assert_eq!(
        servers_to_upstreams(&[stamp.to_string()], &DIRECT),
        vec![up]
    );
    assert!(parse_native_upstream(&stamp[..stamp.len() - 2], &DIRECT).is_none());
    let proxy = UpstreamRoute::Socks5(Arc::new(Socks5Proxy::new(
        "127.0.0.1:9050".parse().unwrap(),
    )));
    assert!(
        parse_native_upstream(stamp, &proxy).is_none(),
        "DNSCrypt 는 UDP 라 프록시를 거치지 못합니다"
    );

    let relayed = format!("{stamp}#sdns://gQ4xOTIuMC4yLjE6NTQ0Mw");
    assert!(!url_uses_hostname(&relayed));
    let up = parse_native_upstream(&relayed, &DIRECT).unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("192.0.2.1:5443".parse().unwrap())
    );
    assert!(matches!(
        &up.transport,
        Transport::Dnscrypt { resolver: Some(resolver), .. }
            if *resolver == "94.140.14.14:5443".parse().unwrap()
    ));
}

#[test]
fn unknown_scheme_skipped() {
    assert!(parse_native_upstream("ftp://1.2.3.4", &DIRECT).is_none());
    assert!(parse_native_upstream("gopher://8.8.8.8", &DIRECT).is_none());
}

#[test]
fn removed_scheme_aliases_are_rejected() {
    for scheme in ["dot", "doh", "h2", "doq", "doh3"] {
        assert!(
            parse_native_upstream(&format!("{scheme}://192.0.2.1"), &DIRECT).is_none(),
            "{scheme}"
        );
    }
}
#[test]
fn bracketed_ipv6_with_port_is_parsed() {
    let up =
        parse_native_upstream("tls://[2001:4860:4860::8888]:8853#dns.google", &DIRECT).unwrap();
    assert_eq!(
        up.endpoint,
        Endpoint::Direct("[2001:4860:4860::8888]:8853".parse().unwrap())
    );
}

#[test]
fn hostname_without_bootstrap_is_rejected() {
    assert!(parse_native_upstream("https://dns.example/dns-query", &DIRECT).is_none());
    let timeout = Duration::from_secs(1);
    assert!(resolve_host_via_bootstrap("dns.example", &[], timeout).is_none());
    assert_eq!(
        resolve_host_via_bootstrap("192.0.2.53", &[], timeout),
        Some("192.0.2.53".parse().unwrap())
    );
}

#[test]
fn malformed_authority_is_rejected() {
    assert!(parse_native_upstream("udp://1.1.1.1:not-a-port", &DIRECT).is_none());
    assert!(parse_native_upstream("udp://1.1.1.1:0", &DIRECT).is_none());
    assert!(parse_native_upstream("https:///dns-query", &DIRECT).is_none());
    assert!(parse_native_upstream("tls://1.1.1.1#", &DIRECT).is_none());
}

#[test]
fn proxy_route_passes_host_names_to_the_proxy() {
    let cfg = Config {
        bootstrap: vec!["192.0.2.53".parse().unwrap()],
        upstream_proxy: Some("127.0.0.1:9050".parse().unwrap()),
        upstream_proxy_username: Some("onet".into()),
        upstream_proxy_password: Some("secret".into()),
        ..Config::default()
    };
    let route = UpstreamRoute::forwarding(&cfg);
    let UpstreamRoute::Socks5(proxy) = &route else {
        panic!("{route:?}");
    };
    assert_eq!(
        **proxy,
        Socks5Proxy::new("127.0.0.1:9050".parse().unwrap())
            .with_credentials("onet", "secret".into())
    );

    let up = parse_native_upstream("tls://dns.example#dns.example", &route).unwrap();
    assert_eq!(
        up,
        Upstream::dot_via(Arc::clone(proxy), "dns.example", 853, "dns.example")
    );
    let up = parse_native_upstream("https://[2001:db8::1]:8443/q#dns.example", &route).unwrap();
    assert_eq!(
        up,
        Upstream::doh_via(Arc::clone(proxy), "2001:db8::1", 8443, "dns.example", "/q")
    );
    for url in ["quic://dns.example", "h3://dns.example", "udp://192.0.2.1"] {
        assert!(parse_native_upstream(url, &route).is_none(), "{url}");
    }
    assert!(native_upstreams(&["192.0.2.1".parse().unwrap()], &[], &route).is_empty());
    assert!(servers_to_upstreams(&["192.0.2.1".to_string()], &route).is_empty());
}

#[test]
fn invalid_client_route_cannot_leak_to_default_upstream() {
    let mut cfg = Config::default();
    cfg.clients.push(onetdns_config::ClientConfig {
        name: "restricted".to_string(),
        ids: vec!["192.0.2.1/32".parse().unwrap()],
        upstreams: vec!["invalid-upstream".to_string()],
        ..Default::default()
    });
    assert!(client_routes(&cfg).is_err());
}

#[test]
fn a_client_route_finds_its_device_by_the_mac_it_names() {
    use onetdns_core::mac::MacText;
    use onetdns_core::{ClientId, ClientInfo};

    let mut cfg = Config::default();
    cfg.clients.push(onetdns_config::ClientConfig {
        name: "tv".to_string(),
        mac: vec!["AA-BB-CC-DD-EE-0F".to_string()],
        upstreams: vec!["192.0.2.53".to_string()],
        ..Default::default()
    });
    let routes = native::ClientRoutes::new(client_routes(&cfg).unwrap());
    let device = |mac: [u8; 6]| ClientInfo {
        source_ip: "198.51.100.1".parse().unwrap(),
        client_id: Some(ClientId::Neighbor(MacText::new(mac))),
        transport: onetdns_core::Transport::Do53Udp,
        authenticated: false,
    };
    assert!(
        routes
            .find(&device([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]))
            .is_some(),
        "프로필에 적은 MAC 의 장치는 그 프로필의 업스트림으로 가야 합니다"
    );
    assert!(
        routes
            .find(&device([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10]))
            .is_none(),
        "대조군이 무효입니다: 다른 장치는 그 프로필의 업스트림으로 가지 않아야 합니다"
    );
}

#[test]
fn a_client_takes_its_upstreams_from_its_first_profile() {
    use onetdns_core::{ClientInfo, Transport};

    let mut cfg = Config::default();
    cfg.clients.push(onetdns_config::ClientConfig {
        name: "kids".to_string(),
        ids: vec!["192.0.2.0/25".parse().unwrap()],
        ..Default::default()
    });
    cfg.clients.push(onetdns_config::ClientConfig {
        name: "lan".to_string(),
        ids: vec!["192.0.2.0/24".parse().unwrap()],
        upstreams: vec!["198.51.100.53".to_string()],
        ..Default::default()
    });
    let routes = native::ClientRoutes::new(client_routes(&cfg).unwrap());
    let from = |ip: &str| ClientInfo {
        source_ip: ip.parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    assert!(
        routes.find(&from("192.0.2.1")).is_none(),
        "업스트림이 없는 첫 프로필의 클라이언트는 서버의 업스트림을 써야 합니다"
    );
    assert!(
        routes.find(&from("192.0.2.200")).is_some(),
        "대조군이 무효입니다: 뒤 프로필에만 맞는 클라이언트는 그 프로필의 업스트림으로 가야 합니다"
    );
}
