use super::*;
use crate::testing::WAIT;

impl TargetLookup {
    pub(crate) fn fixed(cfg: Config) -> Self {
        Self {
            runtime_cfg: Arc::new(SnapshotCell::from_pointee(cfg)),
            resolver: Arc::new(|host: &str, _| Err(format!("No lookup for {host} in tests"))),
        }
    }
}

impl Forwarder {
    fn looking_up(lookup: TargetLookup) -> Self {
        Self {
            lookup,
            relay: Relay::default(),
        }
    }
}

fn head_of(reply: HttpReply) -> String {
    let response = onetdns_http2::AppResponse::Http(reply).into_http1();
    String::from_utf8(response).unwrap()
}

#[test]
fn a_relay_waits_for_its_target_as_long_as_a_query() {
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let forwarder = Forwarder::looking_up(TargetLookup::fixed(Config {
        query_timeout_secs: 1,
        ..Config::default()
    }));
    let target = Destination::new(&format!("https://127.0.0.1:{port}/dns-query")).unwrap();
    let started = std::time::Instant::now();
    let reply = head_of(forwarder.send(&target, ObliviousMedia::Odoh, b"sealed"));
    assert!(reply.starts_with("HTTP/1.1 504 "), "{reply}");
    assert!(reply.contains("proxy-status: OnetDNS; error="), "{reply}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "릴레이가 query_timeout_secs 를 넘겨 대상을 기다렸습니다"
    );
}

#[test]
fn target_addresses_come_from_the_url_or_a_lookup() {
    let cfg = Config::default();
    let forwarder = Forwarder::looking_up(TargetLookup::fixed(cfg.clone()));
    let literal = Destination::new("https://192.0.2.1:8443/q").unwrap();
    assert_eq!(
        forwarder.address(&literal, "odoh", &cfg),
        Some("192.0.2.1:8443".parse().unwrap())
    );
    let named = Destination::new("https://odoh.example/q").unwrap();
    assert_eq!(forwarder.address(&named, "odoh", &cfg), None);
    let unknown = head_of(forwarder.send(&named, ObliviousMedia::Odoh, b"sealed"));
    assert!(unknown.starts_with("HTTP/1.1 502 "), "{unknown}");
    assert!(unknown.contains("error=dns_error\r\n"), "{unknown}");

    let resolver: onetdns_http::HostResolver = Arc::new(|host: &str, _| {
        assert_eq!(host, "odoh.example");
        Ok(vec![IpAddr::from([192, 0, 2, 9])])
    });
    let resolving = Forwarder::looking_up(TargetLookup {
        resolver,
        ..TargetLookup::fixed(cfg.clone())
    });
    assert_eq!(
        resolving.address(&named, "odoh", &cfg),
        Some("192.0.2.9:443".parse().unwrap())
    );
}

#[test]
fn one_request_looks_an_expired_address_up_while_the_others_keep_it() {
    let (started, starts) = std::sync::mpsc::channel();
    let (finish, finished) = std::sync::mpsc::channel::<Vec<IpAddr>>();
    let finished = Mutex::new(finished);
    let resolver: onetdns_http::HostResolver = Arc::new(move |_: &str, _| {
        started.send(()).unwrap();
        let found = finished.lock_recover().recv_timeout(WAIT).unwrap();
        (!found.is_empty())
            .then_some(found)
            .ok_or("not found".into())
    });
    let forwarder = Forwarder::looking_up(TargetLookup {
        resolver,
        ..TargetLookup::fixed(Config::default())
    });
    let named = Destination::new("https://odoh.example/q").unwrap();
    let cfg = Config::default();
    let address = || forwarder.address(&named, "odoh", &cfg);
    let old: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let expire = || *named.addr.lock_recover() = Some((old, Some(Uptime::now())));

    std::thread::scope(|scope| {
        expire();
        let looking = scope.spawn(address);
        starts.recv_timeout(WAIT).unwrap();
        assert_eq!(address(), Some(old));
        finish.send(vec![IpAddr::from([192, 0, 2, 9])]).unwrap();
        let new = Some("192.0.2.9:443".parse().unwrap());
        assert_eq!(looking.join().unwrap(), new);
        assert_eq!(address(), new);

        expire();
        finish.send(Vec::new()).unwrap();
        assert_eq!(address(), Some(old), "찾지 못하면 옛 주소를 써야 합니다");
        starts.recv_timeout(WAIT).unwrap();
        assert_eq!(address(), Some(old));
        assert!(
            starts.try_recv().is_err(),
            "실패한 조회를 바로 되풀이합니다"
        );
    });
}
