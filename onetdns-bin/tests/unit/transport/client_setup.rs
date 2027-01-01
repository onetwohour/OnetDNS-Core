use super::*;

fn now() -> i64 {
    onetdns_core::unix_now() as i64
}

fn decode(stamp: &str) -> Vec<u8> {
    let body = stamp
        .strip_prefix("sdns://")
        .expect("sdns:// 접두사가 없습니다");
    onetdns_core::from_base64url(body).expect("base64url 해독")
}

fn listener(kind: &str, bound: &str) -> OpenAddress {
    let mut transports = onetdns_core::Transport::ALL.into_iter();
    let bound = bound.parse().unwrap();
    OpenAddress {
        transport: transports.find(|each| each.name() == kind).unwrap(),
        configured: bound,
        bound,
    }
}

fn endpoints(dnssec: bool, address: Option<&str>) -> Endpoints {
    Endpoints {
        address: address.map(|text| text.parse().unwrap()),
        hostname: None,
        listeners: Vec::new(),
        doh_path: "/dns-query".to_string(),
        dnssec,
        dnscrypt: None,
        certificate: None,
    }
}

#[test]
fn doh_stamp_matches_a_published_one() {
    // Cloudflare's published stamp, which also sets the no-log and no-filter bits.
    let mut e = endpoints(true, Some("1.0.0.1"));
    e.hostname = Some("dns.cloudflare.com".to_string());
    let stamp = e.stamp(Transport::Doh, 443, e.address).unwrap().unwrap();
    let mut published =
        decode("sdns://AgcAAAAAAAAABzEuMC4wLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5");
    published[1] = STAMP_PROP_DNSSEC as u8;
    assert_eq!(decode(&stamp), published);
}

#[test]
fn pinned_hash_is_encoded_like_a_published_stamp() {
    let published = decode("sdns://AgMAAAAAAAAADDk0LjE0MC4xNC4xNCCbNPrD425-Kx_uSEenN2Yi1M4shzeMLqLUYEcj3T_2KQw5NC4xNDAuMTQuMTQKL2Rucy1xdWVyeQ");
    let hash: [u8; 32] = published[23..55].try_into().unwrap();
    let mut out = vec![0x02];
    out.extend_from_slice(&3u64.to_le_bytes());
    push_lp(&mut out, b"94.140.14.14", "address").unwrap();
    push_vlp(&mut out, &[hash]);
    push_lp(&mut out, b"94.140.14.14", "hostname").unwrap();
    push_lp(&mut out, b"/dns-query", "doh_path").unwrap();
    assert_eq!(out, published);

    let mut two = Vec::new();
    push_vlp(&mut two, &[hash, hash]);
    assert_eq!(
        two[0],
        0x80 | 32,
        "마지막이 아닌 해시에 연속 비트가 없습니다"
    );
    assert_eq!(two[33], 32);
}

#[test]
fn ports_are_written_only_when_not_the_stamp_default() {
    let e = endpoints(false, Some("2001:db8::1"));
    let plain = decode(&e.stamp(Transport::Plain, 53, e.address).unwrap().unwrap());
    assert_eq!(&plain[9..], b"\x0d[2001:db8::1]");
    let plain = decode(&e.stamp(Transport::Plain, 5353, e.address).unwrap().unwrap());
    assert_eq!(&plain[9..], b"\x12[2001:db8::1]:5353");

    let mut e = endpoints(false, None);
    e.hostname = Some("dns.example".to_string());
    let dot = decode(&e.stamp(Transport::Dot, 853, None).unwrap().unwrap());
    assert_eq!(&dot[9..], b"\x00\x00\x0fdns.example:853");
}

#[test]
fn an_address_with_a_port_is_refused_with_its_own_reason() {
    assert_eq!(parse_address("192.0.2.1"), Ok("192.0.2.1".parse().unwrap()));
    assert_eq!(
        parse_address("2001:db8::1"),
        Ok("2001:db8::1".parse().unwrap())
    );
    for text in ["127.0.0.1:5443", "[2001:db8::1]:853"] {
        assert_eq!(
            parse_address(text),
            Err(format!("Enter the IP address without a port: {text}"))
        );
    }
    assert_eq!(
        parse_address("dns.example"),
        Err("Invalid IP address: dns.example".to_string())
    );
    for text in ["0.0.0.0", "::"] {
        let refused = parse_address(text).unwrap_err();
        assert!(
            refused.ends_with(&format!("instead of {text}")),
            "{refused}"
        );
    }
}

#[test]
fn a_stamp_missing_a_required_part_is_left_out() {
    let e = endpoints(false, None);
    assert_eq!(e.stamp(Transport::Plain, 53, None).unwrap(), None);
    assert_eq!(e.stamp(Transport::Doh, 443, None).unwrap(), None);
    let e = endpoints(false, Some("192.0.2.1"));
    assert_eq!(e.stamp(Transport::Dnscrypt, 443, e.address).unwrap(), None);
}

#[test]
fn dnscrypt_stamp_matches_a_published_one() {
    // AdGuard's published stamp, which also sets the no-log bit.
    let mut published = decode("sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20");
    let mut e = endpoints(true, Some("94.140.14.14"));
    e.dnscrypt = Some(DnscryptIdentity {
        provider_name: "2.dnscrypt.default.ns1.adguard.com".to_string(),
        public_key: published[28..60].try_into().unwrap(),
    });
    let stamp = e
        .stamp(Transport::Dnscrypt, 5443, e.address)
        .unwrap()
        .unwrap();
    published[1] = STAMP_PROP_DNSSEC as u8;
    assert_eq!(decode(&stamp), published);
}

#[test]
fn a_relaying_dnscrypt_listener_gets_a_relay_stamp() {
    let stamps = |relay: bool| {
        let cfg = Config {
            dnscrypt_relay: relay,
            ..Config::default()
        };
        let served = Served {
            listeners: vec![listener("dnscrypt", "0.0.0.0:5443")],
            identity: None,
            chain_changes_on_restart: false,
            dnscrypt: Some(DnscryptIdentity {
                provider_name: "2.dnscrypt-cert.onetdns".to_string(),
                public_key: [7; 32],
            }),
        };
        Endpoints::new(
            &cfg,
            served,
            Some("192.0.2.1".parse().unwrap()),
            None,
            &TrustStore::empty(),
            now(),
        )
        .unwrap()
        .stamps()
        .unwrap()
    };
    assert!(stamps(false)
        .iter()
        .all(|(transport, ..)| *transport == Transport::Dnscrypt));
    let relay = stamps(true)
        .into_iter()
        .find(|(transport, ..)| *transport == Transport::DnscryptRelay)
        .expect("릴레이 스탬프");
    assert_eq!(decode(&relay.3), b"\x81\x0e192.0.2.1:5443");

    let e = endpoints(true, Some("2001:db8::1"));
    let on_443 = e.stamp(Transport::DnscryptRelay, 443, e.address).unwrap();
    assert_eq!(decode(&on_443.unwrap()), b"\x81\x0d[2001:db8::1]");
}

fn serving(host: &str, kinds: &[(&'static str, &str)]) -> (Served, Vec<u8>) {
    let made = onetdns_tls::SelfSigned::server(host);
    let leaf = made.certificate().to_vec();
    let served = Served {
        listeners: kinds
            .iter()
            .map(|(kind, bound)| listener(kind, bound))
            .collect(),
        identity: Some(Arc::new(made.into_identity())),
        chain_changes_on_restart: false,
        dnscrypt: None,
    };
    (served, leaf)
}

#[test]
fn listeners_collapse_to_one_entry_per_transport_and_port() {
    let (served, _) = serving(
        "dns.example",
        &[
            ("do53-udp", "0.0.0.0:53"),
            ("do53-tcp", "0.0.0.0:53"),
            ("do53-udp", "[::]:53"),
            ("doh3", "0.0.0.0:8443"),
            ("doh", "0.0.0.0:443"),
            ("dot", "0.0.0.0:853"),
        ],
    );
    let e = Endpoints::new(
        &Config::default(),
        served,
        None,
        None,
        &TrustStore::empty(),
        now(),
    )
    .unwrap();
    assert_eq!(
        e.listeners,
        vec![
            (Transport::Plain, 53, None),
            (Transport::Doh, 443, None),
            (Transport::Dot, 853, None)
        ]
    );
}

#[test]
fn a_listener_on_one_address_needs_no_address_from_the_request() {
    let listeners = vec![
        listener("do53-udp", "127.0.0.1:53"),
        listener("do53-udp", "0.0.0.0:5353"),
        listener("dnscrypt", "127.0.0.1:5443"),
    ];
    let stamps = |requested: Option<&str>| {
        let served = Served {
            listeners: listeners.clone(),
            identity: None,
            chain_changes_on_restart: false,
            dnscrypt: Some(DnscryptIdentity {
                provider_name: "2.dnscrypt-cert.onetdns".to_string(),
                public_key: [7; 32],
            }),
        };
        let requested = requested.map(|ip| ip.parse().unwrap());
        let e = Endpoints::new(
            &Config::default(),
            served,
            requested,
            None,
            &TrustStore::empty(),
            now(),
        )
        .unwrap();
        e.stamps()
            .unwrap()
            .into_iter()
            .map(|(transport, port, address, _)| (transport, port, address))
            .collect::<Vec<_>>()
    };
    let local = Some("127.0.0.1".parse().unwrap());
    assert_eq!(
        stamps(None),
        vec![
            (Transport::Plain, 53, local),
            (Transport::Dnscrypt, 5443, local)
        ],
        "모든 주소에 묶인 리스너는 요청 주소 없이 스탬프를 만들 수 없습니다"
    );
    let lan = Some("192.168.0.10".parse().unwrap());
    assert_eq!(
        stamps(Some("192.168.0.10")),
        vec![
            (Transport::Plain, 53, local),
            (Transport::Plain, 5353, lan),
            (Transport::Dnscrypt, 5443, local)
        ],
        "루프백에 묶인 리스너에 다른 주소로 스탬프를 만들었습니다"
    );
}

#[test]
fn hostname_comes_from_the_certificate() {
    let cfg = Config {
        ddr_name: "DNS.example.".to_string(),
        ..Config::default()
    };
    let (s, _) = serving("dns.example", &[]);
    let e = Endpoints::new(&cfg, s, None, None, &TrustStore::empty(), now()).unwrap();
    assert_eq!(e.hostname(), Some("dns.example"));

    let other = Config {
        ddr_name: "other.example".to_string(),
        ..Config::default()
    };
    let (s, _) = serving("dns.example", &[]);
    let e = Endpoints::new(&other, s, None, None, &TrustStore::empty(), now()).unwrap();
    assert_eq!(
        e.hostname(),
        Some("dns.example"),
        "인증서에 없는 ddr_name을 썼습니다"
    );

    let (s, _) = serving("dns.example", &[]);
    let refused = Endpoints::new(
        &cfg,
        s,
        None,
        Some("other.example"),
        &TrustStore::empty(),
        now(),
    );
    assert!(refused.is_err(), "인증서가 덮지 않는 호스트명을 받았습니다");
}

#[test]
fn only_an_untrusted_chain_is_pinned_in_tls_stamps() {
    let (s, leaf) = serving("dns.example", &[("doh", "0.0.0.0:443")]);
    let tbs = X509::parse(&leaf).unwrap().tbs_raw;
    let e = Endpoints::new(
        &Config::default(),
        s,
        None,
        None,
        &TrustStore::empty(),
        now(),
    )
    .unwrap();
    assert_eq!(e.certificate_status(), Some((false, false)));
    let bytes = decode(&e.stamps().unwrap()[0].3);
    assert_eq!(&bytes[9..11], &[0, 32]);
    assert_eq!(&bytes[11..43], &Sha256::digest(&tbs)[..]);

    let (s, leaf) = serving("dns.example", &[("doh", "0.0.0.0:443")]);
    let store = TrustStore::from_ders([leaf.as_slice()]);
    let e = Endpoints::new(&Config::default(), s, None, None, &store, now()).unwrap();
    assert_eq!(e.certificate_status(), Some((true, false)));
    let bytes = decode(&e.stamps().unwrap()[0].3);
    assert_eq!(&bytes[9..11], &[0, 0], "신뢰하는 체인에 해시를 넣었습니다");
}

fn profile_endpoints(kinds: &[(&'static str, &str)]) -> (Endpoints, Vec<u8>) {
    let (s, leaf) = serving("dns.example", kinds);
    let e = Endpoints::new(
        &Config::default(),
        s,
        Some("192.0.2.1".parse().unwrap()),
        None,
        &TrustStore::empty(),
        now(),
    )
    .unwrap();
    (e, leaf)
}

#[test]
fn profile_for_a_self_signed_certificate_carries_its_root() {
    let (e, leaf) = profile_endpoints(&[("doh", "0.0.0.0:8443")]);
    let profile = e
        .apple_profile(Transport::Doh, &["Home & Co".to_string()])
        .unwrap();
    assert!(profile.contains("<string>https://dns.example:8443/dns-query</string>"));
    assert!(profile.contains("<string>com.apple.security.root</string>"));
    assert!(profile.contains(&format!("<data>{}</data>", onetdns_core::to_base64(&leaf))));
    assert!(profile.contains("<string>192.0.2.1</string>"));
    assert!(profile.contains("<string>Home &amp; Co</string>"));
    assert!(profile.contains("<string>onetdns.dns.example.dns</string>"));
}

#[test]
fn a_path_token_goes_only_where_doh_carries_it() {
    const TOKEN: &str = "000102030405060708090a0b0c0d0e0f";
    let (e, _) = profile_endpoints(&[("doh", "0.0.0.0:8443"), ("dot", "0.0.0.0:853")]);
    assert_eq!(
        e.doh_url(443).as_deref(),
        Some("https://dns.example/dns-query")
    );
    let e = e.with_token(TOKEN);
    let profile = e.apple_profile(Transport::Doh, &[]).unwrap();
    assert!(profile.contains(&format!(
        "<string>https://dns.example:8443/dns-query/{TOKEN}</string>"
    )));
    let stamps = e.stamps().unwrap();
    assert_eq!(
        stamps.iter().map(|stamp| stamp.0).collect::<Vec<_>>(),
        [Transport::Doh],
        "토큰을 싣지 못하는 stamp 는 그 클라이언트를 가리키지 못합니다"
    );
    assert_eq!(
        e.doh_url(8443).as_deref(),
        Some(format!("https://dns.example:8443/dns-query/{TOKEN}").as_str())
    );
    let path = format!("/dns-query/{TOKEN}");
    let length = u8::try_from(path.len()).unwrap();
    assert!(decode(&stamps[0].3).ends_with(&[&[length], path.as_bytes()].concat()));
}

#[test]
fn only_a_certificate_trusted_here_signs_the_profile() {
    let (e, _) = profile_endpoints(&[("doh", "0.0.0.0:443")]);
    assert_eq!(
        e.sign_profile(b"<plist/>"),
        None,
        "이 컴퓨터가 믿지 않는 인증서로 서명했습니다"
    );

    let (s, leaf) = serving("dns.example", &[("doh", "0.0.0.0:443")]);
    let store = TrustStore::from_ders([leaf.as_slice()]);
    let e = Endpoints::new(&Config::default(), s, None, None, &store, now()).unwrap();
    let profile = e.apple_profile(Transport::Doh, &[]).unwrap();
    assert!(!profile.contains("com.apple.security.root"));
    let signed = e
        .sign_profile(profile.as_bytes())
        .expect("믿는 인증서로 서명하지 않았습니다");
    let carries = |part: &[u8]| signed.windows(part.len()).any(|window| window == part);
    assert!(
        carries(profile.as_bytes()),
        "서명한 프로필에 원문이 없습니다"
    );
    assert!(carries(&leaf), "서명한 프로필에 인증서가 없습니다");
}

#[test]
fn profile_is_refused_where_apple_devices_would_fail() {
    let (e, _) = profile_endpoints(&[("dot", "0.0.0.0:8853")]);
    assert!(
        e.apple_profile(Transport::Dot, &[]).is_err(),
        "853이 아닌 DoT를 받았습니다"
    );
    let (e, _) = profile_endpoints(&[("dot", "0.0.0.0:853")]);
    assert!(e.apple_profile(Transport::Dot, &[]).is_ok());
    assert!(e.apple_profile(Transport::Doq, &[]).is_err());

    type Change = fn(&mut ServedCertificate);
    let changes: [(Change, Option<&str>); 6] = [
        (|_| {}, None),
        (
            |cert| cert.parsed[0].eku_server_auth = None,
            Some("serverAuth"),
        ),
        (|cert| lasts(cert, 825 * 86_400 - 1), None),
        (|cert| lasts(cert, 825 * 86_400), Some("825 days or less")),
        (
            |cert| cert.parsed[0].tbs_raw[0] ^= 1,
            Some("does not include its root"),
        ),
        (|cert| cert.ephemeral = true, Some("changes at every start")),
    ];
    for (change, refused) in changes {
        let (mut e, _) = profile_endpoints(&[("doh", "0.0.0.0:443")]);
        change(e.certificate.as_mut().unwrap());
        let made = e.apple_profile(Transport::Doh, &[]);
        match refused {
            Some(reason) => assert!(made.unwrap_err().contains(reason), "{reason}"),
            None => assert!(made.is_ok(), "{made:?}"),
        }
    }
}

fn lasts(cert: &mut ServedCertificate, seconds: i64) {
    let leaf = &mut cert.parsed[0];
    leaf.not_after = leaf.not_before + seconds;
}

#[test]
fn a_profile_names_only_networks_a_device_can_match() {
    let (e, _) = profile_endpoints(&[("doh", "0.0.0.0:443")]);
    let named = |ssids: &[&str]| {
        let ssids: Vec<_> = ssids.iter().map(ToString::to_string).collect();
        e.apple_profile(Transport::Doh, &ssids)
    };
    assert!(!named(&[]).unwrap().contains("OnDemandRules"));
    let longest = "x".repeat(32);
    let profile = named(&["Home", &longest]).unwrap();
    assert!(profile.contains(&format!(
        "<array>\n<string>Home</string>\n<string>{longest}</string>\n</array>"
    )));
    for refused in ["", "a\nb", &"x".repeat(33)] {
        assert!(named(&["Home", refused]).is_err(), "{refused:?}");
    }
}

#[test]
fn a_profile_carries_the_certificate_at_the_top_of_the_chain() {
    let made = onetdns_tls::SelfSigned::server("dns.example");
    let above = onetdns_tls::SelfSigned::server("above.example");
    let chain = made.certificate_pem() + &above.certificate_pem();
    let identity = Identity::from_pem(chain.as_bytes(), made.key_pem().as_bytes()).unwrap();
    let served = Served {
        listeners: vec![listener("doh", "0.0.0.0:443")],
        identity: Some(Arc::new(identity)),
        chain_changes_on_restart: false,
        dnscrypt: None,
    };
    let store = TrustStore::empty();
    let e = Endpoints::new(&Config::default(), served, None, None, &store, now()).unwrap();
    let profile = e.apple_profile(Transport::Doh, &[]).unwrap();
    let carries = |der: &[u8]| profile.contains(&onetdns_core::to_base64(der));
    assert!(carries(above.certificate()));
    assert!(!carries(made.certificate()));
}

#[test]
fn a_profile_points_at_the_listener_it_names() {
    let cases: [(&[(&str, &str)], &str, &str); 3] = [
        (
            &[
                ("dnscrypt", "192.0.2.3:443"),
                ("doh", "192.0.2.4:442"),
                ("doh", "192.0.2.5:443"),
            ],
            "https://dns.example/dns-query",
            "192.0.2.5",
        ),
        (
            &[("dnscrypt", "192.0.2.3:443"), ("doh", "192.0.2.4:8443")],
            "https://dns.example:8443/dns-query",
            "192.0.2.4",
        ),
        (
            &[("doh", "192.0.2.4:8443"), ("doh", "192.0.2.5:8444")],
            "https://dns.example:8443/dns-query",
            "192.0.2.4",
        ),
    ];
    for (kinds, url, address) in cases {
        let (served, _) = serving("dns.example", kinds);
        let store = TrustStore::empty();
        let e = Endpoints::new(&Config::default(), served, None, None, &store, now()).unwrap();
        let profile = e.apple_profile(Transport::Doh, &[]).unwrap();
        assert!(
            profile.contains(&format!("<string>{url}</string>")),
            "{url}"
        );
        assert!(
            profile.contains(&format!("<array>\n<string>{address}</string>\n</array>")),
            "{address}"
        );
        assert!(e.apple_profile(Transport::Dot, &[]).is_err());
    }
}
