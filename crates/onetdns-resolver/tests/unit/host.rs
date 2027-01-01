use super::*;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_core::test_sockets::udp_server;
use onetdns_core::test_time::{ago, wait_until, WAIT};
use onetdns_proto::{RData, RecordType};

use crate::backend::Base;
use crate::upstream::ensure_resolution_sources_not_self;

#[test]
fn the_host_cache_drops_what_expired_when_it_stores() {
    let mut cache = HashMap::new();
    let minute = Duration::from_secs(60);
    let now = onetdns_core::Uptime::now();
    remember(
        &mut cache,
        "old".into(),
        (ago(minute), minute / 2, Ok(Vec::new())),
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
    let (cache, asked) = (HostCache::new(86_400), AtomicUsize::new(0));
    let ask = || {
        let answer = cache.addresses("down.example", WAIT, |_, _| {
            asked.fetch_add(1, Ordering::SeqCst);
            Err("down".into())
        });
        assert_eq!(answer.unwrap_err(), "down");
    };
    let (mut failures, mut kept) = (0, Duration::ZERO);
    while kept < WAIT {
        if let Some(failure) = cache.known.lock_recover().get_mut("down.example") {
            failure.0 = ago(kept);
        }
        ask();
        failures += 1;
        assert_eq!(asked.load(Ordering::SeqCst), failures);
        let (_, ttl, _) = cache.known.lock_recover()["down.example"];
        assert!(ttl > kept, "{failures}번째 실패도 {ttl:?}만 기억했습니다");
        kept = ttl;
    }
    ask();
    assert_eq!(asked.load(Ordering::SeqCst), failures);
}

#[test]
fn lookups_of_one_host_that_come_together_ask_once() {
    let (cache, asked) = (HostCache::new(86_400), AtomicUsize::new(0));
    let (cache, asked) = (&cache, &asked);
    let (asks, asking) = std::sync::mpsc::channel();
    let (answer, answers) = std::sync::mpsc::channel::<()>();
    let address = IpAddr::from([192, 0, 2, 7]);
    let is_followed = || cache.asked.is_followed(|host| host == "one.example");
    std::thread::scope(|scope| {
        let first = scope.spawn(move || {
            cache.addresses("one.example", WAIT, |_, _| {
                asks.send(()).unwrap();
                answers.recv_timeout(WAIT).unwrap();
                Ok((vec![address], 0))
            })
        });
        asking.recv_timeout(WAIT).unwrap();
        let again = |host: &str, timeout| {
            cache.addresses(host, timeout, |_, _| {
                asked.fetch_add(1, Ordering::SeqCst);
                Err("asked again".into())
            })
        };
        let late = again("one.example", Duration::from_millis(1)).unwrap_err();
        assert!(late.contains("did not end in time"), "{late}");
        let elsewhere = again("other.example", WAIT).unwrap_err();
        assert_eq!(
            (&*elsewhere, asked.load(Ordering::SeqCst)),
            ("asked again", 1)
        );

        let second = scope.spawn(move || again("ONE.example.", WAIT));
        wait_until(
            "같은 이름의 조회가 앞 조회를 기다리지 않습니다",
            is_followed,
        );
        answer.send(()).unwrap();
        for lookup in [first, second] {
            assert_eq!(lookup.join().unwrap().unwrap(), [address]);
        }
    });
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[test]
fn a_host_lookup_that_panics_fails_those_who_wait_for_it() {
    let cache = HostCache::new(86_400);
    let is_followed = || cache.asked.is_followed(|host| host == "lost.example");
    std::thread::scope(|scope| {
        let first = scope.spawn(|| {
            cache.addresses("lost.example", WAIT, |_, _| {
                wait_until("뒤따른 조회가 기다리지 않습니다", is_followed);
                panic!("lost")
            })
        });
        wait_until("조회를 시작하지 않습니다", || {
            cache.asked.in_flight() == 1
        });
        let answer = |_: &str, _: Duration| Ok((vec![IpAddr::from([192, 0, 2, 8])], 60));
        let second = cache.addresses("lost.example", WAIT, answer).unwrap_err();
        assert!(second.contains("without an answer"), "{second}");
        assert!(first.join().is_err());
        assert!(cache.addresses("lost.example", WAIT, answer).is_ok());
    });
}

fn over(resolver: impl crate::testing::Resolver) -> HostLookup {
    HostLookup::through(Backend::One(Arc::new(resolver).into()))
}

struct ShortAlias;

impl crate::testing::Resolver for ShortAlias {
    fn resolve(&self, request: &onetdns_proto::Message) -> Option<onetdns_proto::Message> {
        let question = request.question.as_ref()?;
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
    let lookup = over(ShortAlias);
    let (addresses, ttl) = lookup.addresses("alias.example", "test", WAIT).unwrap();
    assert_eq!(addresses, [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))]);
    assert_eq!(ttl, 5, "별칭이 바뀐 뒤에도 옛 주소를 쓰게 됩니다");
}

struct SlowAaaa;

const AAAA_DELAY: Duration = WAIT;

impl crate::testing::Resolver for SlowAaaa {
    fn resolve(&self, request: &onetdns_proto::Message) -> Option<onetdns_proto::Message> {
        let question = request.question.as_ref()?;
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
    let lookup = over(SlowAaaa);
    let started = std::time::Instant::now();
    let (addresses, _) = lookup
        .addresses("slow.example", "test", AAAA_DELAY * 2)
        .unwrap();
    assert_eq!(addresses, [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8))]);
    assert!(
        started.elapsed() < AAAA_DELAY,
        "AAAA를 기다리느라 연결할 시간을 다 썼습니다"
    );
}

#[test]
fn the_wait_for_the_other_family_ends_with_the_time_there_was() {
    let lookup = over(SlowAaaa);
    wait_until(
        "주어진 시간을 넘겨 다른 주소를 기다립니다",
        || {
            let started = std::time::Instant::now();
            let found = lookup.addresses("slow.example", "test", RESOLUTION_DELAY / 2);
            found.is_ok() && started.elapsed() < RESOLUTION_DELAY
        },
    );
}

#[test]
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
fn blocklist_hosts_resolve_through_the_upstreams_not_bootstrap() {
    let upstream = udp_server(([127, 0, 0, 1], 0), |request| {
        let address = RData::A(Ipv4Addr::new(192, 0, 2, 7));
        let mut response = onetdns_core::test_sockets::answer_for(request, address);
        if request.asked().qtype != RecordType::A {
            response.answers.clear();
        }
        response
    });

    let mut config = Config::default();
    config.upstream_urls = vec![format!("udp://{upstream}")];
    config.bootstrap = vec!["192.0.2.1".parse().unwrap()];
    let resolve = blocklist_host_resolver(&config);
    assert_eq!(
        resolve("lists.example", Duration::from_secs(2)),
        Ok(vec![IpAddr::from([192, 0, 2, 7])])
    );
}

#[test]
fn a_recursive_host_lookup_asks_no_server_the_config_denies() {
    let denied = "root_hints = [\"9.9.9.9\"]\nrecurse_deny_server = [\"9.9.9.9/32\"]\n";
    let backend = recursive_backend(&Config::from_toml_str(denied).unwrap());
    let Base::Recurse(recursion) = backend.recursor else {
        panic!("재귀 해석기가 아닙니다");
    };
    let host = Name::from_str("lists.example").unwrap();
    assert_eq!(
        recursion.recursor.resolve(&host, RecordType::A).err(),
        Some(onetdns_recurse::RecurseError::NoReachableNs)
    );
}

#[test]
fn blocklist_host_lookups_stop_at_the_callers_timeout() {
    // Bound but never read, so queries go unanswered instead of being refused.
    let upstream = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut config = Config::default();
    config.upstream_urls = vec![format!("udp://{}", upstream.local_addr().unwrap())];
    config.query_timeout_secs = 2 * WAIT.as_secs();
    let resolve = blocklist_host_resolver(&config);
    let started = std::time::Instant::now();
    let result = resolve("lists.example", Duration::from_millis(300));
    assert!(started.elapsed() < WAIT, "{result:?}");
    assert!(result.unwrap_err().contains("did not answer in time"));
    drop(upstream);
}
