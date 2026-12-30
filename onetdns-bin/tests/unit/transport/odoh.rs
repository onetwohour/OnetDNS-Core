use super::*;

impl TargetLookup {
    /// `cfg` as the running config, with no resolution of its own.
    pub(crate) fn fixed(cfg: Config) -> Self {
        Self {
            runtime_cfg: Arc::new(SnapshotCell::from_pointee(cfg)),
            resolver: Arc::new(|host: &str, _| Err(format!("No lookup for {host} in tests"))),
        }
    }
}

#[test]
fn a_relay_waits_for_its_target_as_long_as_a_query() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let cfg = Config {
        query_timeout_secs: 1,
        ..Config::default()
    };
    let forwarder = Forwarder {
        lookup: TargetLookup::fixed(cfg),
        relay: Relay::default(),
    };
    let target = Destination::new(&format!("https://127.0.0.1:{port}/dns-query")).unwrap();
    let started = std::time::Instant::now();
    let reply = forwarder.send(&target, b"sealed", ObliviousMedia::Odoh);
    assert!(matches!(reply, ObliviousReply::ProxyError { .. }));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "릴레이가 query_timeout_secs 를 넘겨 대상을 기다렸습니다"
    );
}

#[test]
fn only_standard_queries_reach_the_resolver() {
    let name = onetdns_proto::Name::from_str("zone.test").unwrap();
    let query = onetdns_proto::Message::query(7, name.clone(), onetdns_proto::RecordType::SOA);
    assert_eq!(refused_unless_query(&query.try_encode().unwrap()), None);
    let mut update = query.clone();
    update.header.opcode = 5;
    let mut notify = query.clone();
    notify.header.opcode = 4;
    let axfr = onetdns_proto::Message::query(7, name.clone(), onetdns_proto::RecordType(252));
    let ixfr = onetdns_proto::Message::query(7, name, onetdns_proto::RecordType(251));
    for (label, other) in [
        ("UPDATE", update),
        ("NOTIFY", notify),
        ("AXFR", axfr),
        ("IXFR", ixfr),
    ] {
        let refused = refused_unless_query(&other.try_encode().unwrap()).expect(label);
        let refused = onetdns_proto::Message::parse(&refused).unwrap();
        assert_eq!(refused.header.id, 7);
        assert_eq!(
            refused.header.rcode,
            onetdns_proto::ResponseCode::Refused.0,
            "{label}"
        );
    }
}

fn proxy(targets: &[&str]) -> OdohProxy {
    proxy_looking_up(targets, TargetLookup::fixed(Config::default()))
}

fn proxy_looking_up(targets: &[&str], lookup: TargetLookup) -> OdohProxy {
    let targets: Vec<String> = targets.iter().map(|target| target.to_string()).collect();
    OdohProxy::new(&targets, lookup, Relay::default())
}

#[test]
fn proxy_targets_match_by_host_port_and_exact_path() {
    let proxy = proxy(&[
        "https://Odoh.Example/dns-query",
        "https://192.0.2.1:8443/q#odoh.example",
        "https://[2001:db8::1]/q",
    ]);
    let found = |host: &str, path: &str| {
        proxy.find(host, path).map(|target| {
            (
                target.host.as_str(),
                target.port,
                target.server_name.as_str(),
            )
        })
    };
    assert_eq!(
        found("odoh.example", "/dns-query"),
        Some(("odoh.example", 443, "Odoh.Example"))
    );
    assert!(found("ODOH.EXAMPLE:443", "/dns-query").is_some());
    assert!(found("odoh.example:8443", "/dns-query").is_none());
    assert!(found("odoh.example", "/dns-query/").is_none());
    assert!(found("odoh.example", "/DNS-QUERY").is_none());
    assert!(found("other.example", "/dns-query").is_none());
    assert_eq!(
        found("192.0.2.1:8443", "/q"),
        Some(("192.0.2.1", 8443, "odoh.example"))
    );
    assert!(found("192.0.2.1", "/q").is_none());
    assert!(found("[2001:db8::1]", "/q").is_some());
    assert!(found("[2001:db8::1]:443", "/q").is_some());
    assert!(found("[2001:db8::1", "/q").is_none());
    assert!(found("odoh.example:0", "/dns-query").is_none());
}

#[test]
/// An address literal needs no lookup. Without `bootstrap`, a hostname goes to this server's
/// own resolution, and one it cannot resolve has no address.
fn proxy_target_addresses_come_from_the_url_or_a_lookup() {
    let proxy = proxy(&["https://192.0.2.1:8443/q", "https://odoh.example/q"]);
    let literal = proxy.find("192.0.2.1:8443", "/q").unwrap();
    let cfg = Config::default();
    assert_eq!(
        proxy.forwarder.address(literal, "odoh", &cfg),
        Some("192.0.2.1:8443".parse().unwrap())
    );
    let named = proxy.find("odoh.example", "/q").unwrap();
    assert_eq!(proxy.forwarder.address(named, "odoh", &cfg), None);
    assert!(matches!(
        proxy.relay("odoh.example", "/q", b"sealed"),
        ObliviousReply::ProxyError {
            status: "502",
            error: "dns_error"
        }
    ));

    let resolver: onetdns_http::HostResolver = Arc::new(|host: &str, _| {
        assert_eq!(host, "odoh.example");
        Ok(vec![IpAddr::from([192, 0, 2, 9])])
    });
    let lookup = TargetLookup {
        resolver,
        ..TargetLookup::fixed(Config::default())
    };
    let resolved = proxy_looking_up(&["https://odoh.example/q"], lookup);
    let named = resolved.find("odoh.example", "/q").unwrap();
    assert_eq!(
        resolved.forwarder.address(named, "odoh", &cfg),
        Some("192.0.2.9:443".parse().unwrap())
    );
}

#[test]
fn relays_pass_admission_before_anything_is_sent() {
    let service = ObliviousDoh {
        target: None,
        proxy: Some(proxy(&["https://odoh.example/q"])),
        gateway: None,
        ohttp_relays: None,
    };
    let conn = |admission: RelayAdmission| ObliviousConn {
        service: &service,
        peer: "192.0.2.9:4000".parse().unwrap(),
        resolve: |_: &[u8]| Ok(None),
        admit_relay: move || admission,
    };
    let reply = |admission| conn(admission).proxy("odoh.example", "/q", b"sealed");
    assert!(matches!(reply(RelayAdmission::Drop), ObliviousReply::Drop));
    assert!(matches!(
        reply(RelayAdmission::Deny),
        ObliviousReply::ProxyError {
            status: "403",
            error: "http_request_denied"
        }
    ));
    assert!(matches!(
        reply(RelayAdmission::Throttle),
        ObliviousReply::Status("429")
    ));
    assert!(matches!(
        conn(RelayAdmission::Allow).proxy("elsewhere.example", "/q", b"sealed"),
        ObliviousReply::ProxyError {
            status: "403",
            error: "http_request_denied"
        }
    ));
    assert!(matches!(
        conn(RelayAdmission::Allow).target(b"sealed"),
        ObliviousReply::ProxyError {
            status: "400",
            error: "http_request_error"
        }
    ));
    assert!(conn(RelayAdmission::Allow).configs().is_none());
}
