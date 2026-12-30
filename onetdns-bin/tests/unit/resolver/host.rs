use super::*;
use std::net::Ipv4Addr;

use crate::resolver::upstream::ensure_resolution_sources_not_self;

#[test]
fn the_host_cache_drops_what_expired_when_it_stores() {
    let mut cache = HashMap::new();
    let minute = Duration::from_secs(60);
    let now = onetdns_core::Uptime::now();
    remember(
        &mut cache,
        "old".into(),
        (now - minute, minute / 2, Ok(Vec::new())),
    );
    remember(&mut cache, "fresh".into(), (now, minute, Ok(Vec::new())));
    assert_eq!(
        cache.keys().collect::<Vec<_>>(),
        ["fresh"],
        "만료한 호스트가 캐시에 남았습니다"
    );
}

#[test]
fn a_host_that_keeps_failing_is_asked_less_often() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = calls.clone();
    let resolver = cached_host_resolver(86_400, move |_, _| {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err("down".into())
    });
    let ask = || resolver("down.example", Duration::from_secs(1)).unwrap_err();
    let first = crate::cache::failure_ttl(None);
    ask();
    ask();
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    std::thread::sleep(first + first / 20);
    ask();
    std::thread::sleep(first + first / 20);
    ask();
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "되풀이되는 실패를 처음과 같은 시간만 기억했습니다"
    );
}

/// Answers through a CNAME of TTL 5 to an A of TTL 300.
struct ShortAlias;

impl native::Resolver for ShortAlias {
    fn resolve(&self, request: &onetdns_proto::Message) -> Option<onetdns_proto::Message> {
        let question = request.questions.first()?;
        let target = onetdns_proto::Name::from_str("target.example").unwrap();
        let mut response = request.clone();
        response.header.response = true;
        response.answers.push(onetdns_proto::Record::new(
            question.name.clone(),
            5,
            onetdns_proto::RData::Cname(target.clone()),
        ));
        if question.qtype == onetdns_proto::RecordType::A {
            response.answers.push(onetdns_proto::Record::new(
                target,
                300,
                onetdns_proto::RData::A(Ipv4Addr::new(192, 0, 2, 7)),
            ));
        }
        Some(response)
    }
}

#[test]
fn a_host_behind_an_alias_is_kept_no_longer_than_the_alias() {
    let resolver: Arc<dyn native::Resolver> = Arc::new(ShortAlias);
    let (addresses, ttl) =
        resolve_host_addresses(&resolver, "alias.example", "test", Duration::from_secs(5)).unwrap();
    assert_eq!(addresses, [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
    assert_eq!(ttl, 5, "별칭이 바뀐 뒤에도 옛 주소를 쓰게 됩니다");
}

/// Answers A at once and AAAA only after `AAAA_DELAY`.
struct SlowAaaa;

const AAAA_DELAY: Duration = Duration::from_secs(3);

impl native::Resolver for SlowAaaa {
    fn resolve(&self, request: &onetdns_proto::Message) -> Option<onetdns_proto::Message> {
        let question = request.questions.first()?;
        let mut response = request.clone();
        response.header.response = true;
        if question.qtype == onetdns_proto::RecordType::AAAA {
            std::thread::sleep(AAAA_DELAY);
            return Some(response);
        }
        response.answers.push(onetdns_proto::Record::new(
            question.name.clone(),
            300,
            onetdns_proto::RData::A(Ipv4Addr::new(192, 0, 2, 8)),
        ));
        Some(response)
    }
}

#[test]
fn addresses_at_hand_do_not_wait_for_the_other_family() {
    let resolver: Arc<dyn native::Resolver> = Arc::new(SlowAaaa);
    let started = std::time::Instant::now();
    let (addresses, _) =
        resolve_host_addresses(&resolver, "slow.example", "test", AAAA_DELAY * 2).unwrap();
    assert_eq!(addresses, [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8))]);
    assert!(
        started.elapsed() < AAAA_DELAY,
        "AAAA를 기다리느라 연결할 시간을 다 썼습니다"
    );
}

#[test]
/// Asking this machine would loop while the server is starting.
fn revocation_dns_servers_never_include_loopback() {
    let mut config = Config::default();
    config.bootstrap = vec![
        "127.0.0.1".parse().unwrap(),
        "::1".parse().unwrap(),
        "1.1.1.1".parse().unwrap(),
    ];
    assert_eq!(
        revocation_dns_servers(&config),
        vec!["1.1.1.1".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn wildcard_listener_rejects_local_interface_resolution_sources() {
    let socket = onetdns_core::udp::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    if socket.connect("192.0.2.1:9").is_err() {
        return;
    }
    let local_ip = socket.local_addr().unwrap().ip();
    if local_ip.is_loopback() || local_ip.is_unspecified() {
        return;
    }

    let mut config = Config::default();
    config.listen = vec!["0.0.0.0:53".parse().unwrap()];
    config.bootstrap = vec![local_ip];
    assert!(ensure_resolution_sources_not_self(&config).is_err());

    config.bootstrap.clear();
    config.root_hints = vec![local_ip];
    assert!(ensure_resolution_sources_not_self(&config).is_err());

    config.root_hints.clear();
    config.upstreams = vec![local_ip];
    assert!(ensure_resolution_sources_not_self(&config).is_err());
    assert!(revocation_dns_servers(&config).is_empty());
}

#[test]
/// `bootstrap` points nowhere, so a lookup sent there would fail.
fn blocklist_hosts_resolve_through_the_upstreams_not_bootstrap() {
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let port = upstream.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = upstream.recv_from(&mut buf) {
            let Ok(request) = onetdns_proto::Message::parse(&buf[..n]) else {
                continue;
            };
            let mut response = onetdns_proto::Message::default();
            response.header.id = request.header.id;
            response.header.response = true;
            response.header.recursion_desired = request.header.recursion_desired;
            response.header.recursion_available = true;
            response.questions = request.questions.clone();
            if let Some(question) = request
                .questions
                .first()
                .filter(|question| question.qtype == onetdns_proto::RecordType::A)
            {
                response.answers.push(onetdns_proto::Record::new(
                    question.name.clone(),
                    60,
                    onetdns_proto::RData::A(Ipv4Addr::new(192, 0, 2, 7)),
                ));
            }
            let _ = upstream.send_to(&response.try_encode().unwrap(), from);
        }
    });

    let mut config = Config::default();
    config.upstream_urls = vec![format!("udp://127.0.0.1:{port}")];
    config.bootstrap = vec!["192.0.2.1".parse().unwrap()];
    let resolve = blocklist_host_resolver(&config);
    assert_eq!(
        resolve("lists.example", Duration::from_secs(2)),
        Ok(vec![IpAddr::from([192, 0, 2, 7])])
    );
}

#[test]
fn blocklist_host_lookups_stop_at_the_callers_timeout() {
    // Bound but never read, so queries go unanswered instead of being refused.
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut config = Config::default();
    config.upstream_urls = vec![format!("udp://{}", upstream.local_addr().unwrap())];
    let resolve = blocklist_host_resolver(&config);
    let started = std::time::Instant::now();
    let result = resolve("lists.example", Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(2), "{result:?}");
    assert!(result.unwrap_err().contains("did not answer in time"));
    drop(upstream);
}
