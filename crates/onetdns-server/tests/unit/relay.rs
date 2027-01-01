use super::*;

use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use onetdns_config::OhttpRelay;
use onetdns_core::places::Pool;
use onetdns_core::poll::Poller;
use onetdns_core::quota::EXCHANGE_BYTES;
use onetdns_core::test_alloc::kept;
use onetdns_core::test_sockets::{answer_for, udp_server};
use onetdns_core::ClientInfo;
use onetdns_proto::{RData, Record};
use onetdns_resolver::alone::alone;
use onetdns_resolver::cache::CacheLayer;
use onetdns_resolver::testing::{forwarding_to, over};
use onetdns_runtime::{LaneDisposition, Relay, Transport};
use onetdns_security::IpAcl;

use crate::testing::{server_over, AlwaysThrottle, TestLane};

fn proxying(targets: &[&str]) -> Config {
    Config {
        odoh_proxy_targets: targets.iter().map(|url| url.to_string()).collect(),
        query_timeout_secs: 1,
        ..Config::default()
    }
}

fn relays(cfg: &Config) -> Relays {
    Relays::new(cfg, TrustStore::system)
}

fn sealed(host: &str) -> Relay<'_> {
    let path = "/q";
    Relay {
        to: RelayTo::Target { host, path },
        message: b"sealed",
    }
}

fn client<'a>() -> RequestCtx<'a> {
    RequestCtx::new("192.0.2.9:5353".parse().unwrap(), Transport::DoH)
}

fn unused() -> std::net::SocketAddr {
    ([127, 0, 0, 1], 9).into()
}

#[test]
fn proxy_targets_match_by_host_port_and_exact_path() {
    let relays = relays(&proxying(&[
        "https://Odoh.Example/dns-query",
        "https://192.0.2.1:8443/q#odoh.example",
        "https://[2001:db8::1]/q",
        "https://odoh.example/dns-query#later.example",
        "https://odoh.example:8443/other",
    ]));
    assert_eq!(relays.targets.len(), 4);
    let found = |host: &str, path: &str| {
        let to = relays.target(host, path)?;
        Some(to.key())
    };
    let named = ("odoh.example", 443, "/dns-query");
    assert_eq!(found("odoh.example", "/dns-query"), Some(named));
    assert_eq!(found("ODOH.EXAMPLE:443", "/dns-query"), Some(named));
    let other = ("odoh.example", 8443, "/other");
    assert_eq!(found("odoh.example:8443", "/other"), Some(other));
    let v4 = ("192.0.2.1", 8443, "/q");
    assert_eq!(found("192.0.2.1:8443", "/q"), Some(v4));
    let v6 = ("2001:db8::1", 443, "/q");
    assert_eq!(found("[2001:db8::1]", "/q"), Some(v6));
    assert_eq!(found("[2001:db8::1]:443", "/q"), Some(v6));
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
fn each_relay_path_names_its_gateway() {
    let relay = |path: &str, host: &str| OhttpRelay {
        path: path.into(),
        gateway: format!("https://{host}/gateway"),
    };
    let relays = relays(&Config {
        ohttp_relays: vec![relay("/z", "last.example"), relay("/a", "first.example")],
        ..Config::default()
    });
    for (path, host) in [(b"/a", "first.example"), (b"/z", "last.example")] {
        let to = relays.find(RelayTo::GatewayOf { relay: path });
        let to = to.unwrap_or_else(|_| panic!("{host}를 찾지 못했습니다"));
        assert_eq!(to.key(), (host, 443, "/gateway"));
        assert!(to.server.media() == ObliviousMedia::Ohttp && relays.takes(path));
    }
    let other = relays.find(RelayTo::GatewayOf { relay: b"/A" });
    assert!(matches!(other, Err(AppResponse::Status("404"))));
    assert!(!relays.takes(b"/A") && relays.relays_ohttp() && !relays.proxies_odoh());
}

#[test]
fn a_named_target_is_looked_up_where_queries_are_resolved() {
    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let asked = Arc::new(AtomicUsize::new(0));
    let upstream = udp_server(([127, 0, 0, 1], 0), {
        let asked = asked.clone();
        move |request: &Message| {
            asked.fetch_add(1, Ordering::Relaxed);
            let question = request.asked();
            let name = question.name.to_ascii_lower();
            match (name.trim_end_matches('.'), question.qtype) {
                ("both.example", RecordType::A) => {
                    let mut answer = answer_for(request, RData::A(Ipv4Addr::new(192, 0, 2, 9)));
                    let lower = RData::A(Ipv4Addr::new(192, 0, 2, 1));
                    let name = question.name.clone();
                    answer.answers.push(Record::new(name, 60, lower));
                    answer
                }
                ("v6.example", RecordType::AAAA) => answer_for(request, RData::Aaaa(v6)),
                _ => {
                    let mut empty = answer_for(request, RData::A(Ipv4Addr::LOCALHOST));
                    empty.answers.clear();
                    empty
                }
            }
        }
    });
    let cache = CacheLayer::new(64, 1, 0, 86_400, 60, 86_400);
    let server = server_over("", over(forwarding_to(upstream), cache));
    let found = |url: &str| {
        let to = Destination::new(url, ObliviousMedia::Odoh, TrustStore::system()).unwrap();
        let chains = server.features.load().chains.clone();
        let chain = chains.default_chain();
        alone(&server.blocking, async |net| to.find(net, chain).await).unwrap()
    };
    let lowest = Some("192.0.2.1:8443".parse().unwrap());
    assert_eq!(found("https://both.example:8443/q"), lowest);
    assert_eq!(found("https://both.example:8443/q"), lowest);
    assert_eq!(
        asked.load(Ordering::Relaxed),
        1,
        "캐시에 있는 주소를 다시 물었습니다"
    );
    assert_eq!(
        found("https://v6.example/q"),
        Some(std::net::SocketAddr::new(v6.into(), 443))
    );
    let before = asked.load(Ordering::Relaxed);
    assert_eq!(
        found("https://198.51.100.7/q"),
        Some("198.51.100.7:443".parse().unwrap())
    );
    assert_eq!(asked.load(Ordering::Relaxed), before);
    assert_eq!(found("https://none.example/q"), None);
}

#[test]
fn one_lane_waits_for_many_relays_each_as_long_as_for_a_query() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = silent.local_addr().unwrap().to_string();
    let server = server_over("", forwarding_to(unused()));
    let cfg = proxying(&[&format!("https://{host}/q")]);
    server.relay_to(&cfg, TrustStore::system());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let started = Instant::now();
    for _ in 0..32 {
        let taken = lane.relay(sealed(&host), &client());
        assert_eq!(taken, LaneDisposition::Submitted);
    }
    let submitted = Instant::now();
    let timeout = Duration::from_secs(cfg.query_timeout_secs);
    lane.pass_to(started + timeout - Duration::from_nanos(1));
    assert!(lane.out.relayed.is_empty(), "질의보다 일찍 그만뒀습니다");
    lane.pass_to(submitted + timeout);
    assert_eq!(lane.out.relayed.len(), 32, "질의보다 오래 기다립니다");
    for reply in &lane.out.relayed {
        assert!(reply.starts_with("HTTP/1.1 504 "), "{reply}");
        assert!(reply.contains("error=connection_timeout\r\n"), "{reply}");
    }
}

#[test]
fn a_relay_that_cannot_reach_its_target_says_why() {
    let nowhere = udp_server(([127, 0, 0, 1], 0), |request: &Message| {
        let mut missing = answer_for(request, RData::A(Ipv4Addr::LOCALHOST));
        missing.answers.clear();
        missing.header.rcode = 3;
        missing
    });
    let server = server_over("", forwarding_to(nowhere));
    let closing = TcpListener::bind("127.0.0.1:0").unwrap();
    let hangs_up = closing.local_addr().unwrap().to_string();
    std::thread::spawn(move || closing.incoming().for_each(drop));
    let targets = ["https://gone.example/q", &format!("https://{hangs_up}/q")];
    server.relay_to(&proxying(&targets), TrustStore::system());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    for (host, status, error) in [
        ("gone.example", "502", "dns_error"),
        (&hangs_up[..], "502", "connection_terminated"),
        ("other.example", "403", "http_request_denied"),
    ] {
        lane.out.relayed.clear();
        lane.relay(sealed(host), &client());
        lane.finish();
        let [reply] = &lane.out.relayed[..] else {
            panic!("{host}: 답이 하나가 아닙니다");
        };
        let expected = format!("HTTP/1.1 {status} ");
        assert!(reply.starts_with(&expected), "{host}: {reply}");
        let told = format!("proxy-status: OnetDNS; error={error}\r\n");
        assert!(reply.contains(&told), "{host}: {reply}");
    }
}

fn keeps_nothing(mut refused: impl FnMut() -> LaneDisposition, how: LaneDisposition) {
    assert_eq!(refused(), how);
    let kept = kept(|| (0..64).for_each(|_| assert_eq!(refused(), how)));
    assert_eq!(kept, 0, "받지 않은 릴레이의 자리가 남았습니다");
}

#[test]
fn a_relayed_request_passes_the_admission_of_a_query() {
    let server = server_over("", forwarding_to(unused()));
    server.relay_to(&proxying(&["https://127.0.0.1/q"]), TrustStore::system());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    let from = || vec!["192.0.2.9/32".parse().unwrap()];

    server.set_acl(IpAcl::new(vec![], from(), true));
    let taken = lane.relay(sealed("127.0.0.1"), &client());
    assert_eq!(taken, LaneDisposition::Respond);
    let denied = lane.out.relayed.pop().unwrap();
    assert!(denied.starts_with("HTTP/1.1 403 "), "{denied}");

    server.set_acl(IpAcl::allow_all().with_drop(from()));
    let taken = lane.relay(sealed("127.0.0.1"), &client());
    assert_eq!((taken, lane.out.silent), (LaneDisposition::Respond, 1));
    let refused = || lane.relay(sealed("127.0.0.1"), &client());
    keeps_nothing(refused, LaneDisposition::Respond);

    server.set_acl(IpAcl::allow_all());
    server.set_limiters(vec![Arc::new(AlwaysThrottle)]);
    let taken = lane.relay(sealed("127.0.0.1"), &client());
    assert_eq!(taken, LaneDisposition::Respond);
    let throttled = lane.out.relayed.pop().unwrap();
    assert!(throttled.starts_with("HTTP/1.1 429 "), "{throttled}");
    assert!(lane.out.relayed.is_empty());
}

struct Counting(AtomicUsize);

impl RateLimiter for Counting {
    fn check(&self, _: &ClientInfo) -> RateDecision {
        self.0.fetch_add(1, Ordering::Relaxed);
        RateDecision::Permit
    }

    fn refund(&self, _: &ClientInfo) {}
}

#[test]
fn a_relay_without_room_waits_uncounted() {
    static NONE_LEFT: Pool = Pool::new(|| 0);
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = silent.local_addr().unwrap().to_string();
    let server = server_over("", forwarding_to(unused()));
    server.relay_to(
        &proxying(&[&format!("https://{host}/q")]),
        TrustStore::system(),
    );
    let limiter = Arc::new(Counting(AtomicUsize::new(0)));
    server.set_limiters(vec![limiter.clone()]);
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    lane.net.limit_to(&NONE_LEFT);
    let mut relay = || lane.relay(sealed(&host), &client());
    assert_eq!(relay(), LaneDisposition::Submitted);
    keeps_nothing(relay, LaneDisposition::Full);
    assert_eq!(limiter.0.load(Ordering::Relaxed), 1);
    lane.finish();
    assert!(lane.lane.has_room());
}

#[test]
fn a_relayed_message_counts_against_the_room_of_its_lane() {
    static FEW: Pool = Pool::new(|| 4);
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = silent.local_addr().unwrap().to_string();
    let server = server_over("", forwarding_to(unused()));
    let cfg = proxying(&[&format!("https://{host}/q")]);
    server.relay_to(&cfg, TrustStore::system());
    let poller = Poller::new().unwrap();
    let mut lane = TestLane::new(&server, &poller);
    lane.net.limit_to(&FEW);
    let short = sealed(&host);
    let message = &vec![0; 2 * EXCHANGE_BYTES][..];
    let long = Relay { message, ..short };
    for (relay, expected) in [
        (short, LaneDisposition::Submitted),
        (long, LaneDisposition::Full),
        (short, LaneDisposition::Submitted),
    ] {
        assert_eq!(lane.relay(relay, &client()), expected);
    }
    lane.finish();
}

#[test]
fn a_config_brings_its_relays_and_their_timeout() {
    let build = |cfg: &Config| {
        let features = crate::config::build_native_features(cfg, None);
        features.unwrap().relays
    };
    let none = build(&Config::default());
    assert!(!none.proxies_odoh() && !none.relays_ohttp());
    let relays = build(&proxying(&["https://odoh.example/q"]));
    assert!(relays.proxies_odoh() && !relays.relays_ohttp());
    assert_eq!(relays.timeout, Duration::from_secs(1));
}
