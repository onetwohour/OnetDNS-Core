use super::*;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use std::sync::atomic::{AtomicUsize, Ordering};

use onetdns_proto::{Name, RData, RecordType};
use onetdns_tls::KeyExchangePolicy;

use crate::forwarder::Forwarder;
use crate::testing::proxy::{self, Mode, Request};
use crate::testing::tls::{dot_upstream, Script};
use crate::upstream::Upstream;
use crate::Socks5Proxy;

fn dot_server(ip: Ipv4Addr) -> (SocketAddr, Arc<TrustStore>) {
    let upstream = dot_upstream(ip, Script::Each);
    (upstream.addr, upstream.trust)
}

/// Counts connections and full-handshake signatures.
fn dot_server_ex(
    ip: Ipv4Addr,
) -> (
    SocketAddr,
    Arc<TrustStore>,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
) {
    let upstream = dot_upstream(ip, Script::Each);
    (
        upstream.addr,
        upstream.trust,
        upstream.accepts,
        upstream.signatures,
    )
}

fn q(id: u16, name: &str) -> Message {
    Message::query(id, Name::from_str(name).unwrap(), RecordType::A)
}

#[test]
fn dot_forward_verified_and_reuses_connection() {
    let (addr, trust) = dot_server(Ipv4Addr::new(3, 3, 3, 3));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "dns.test")],
        Duration::from_secs(3),
    )
    .with_trust(trust);

    let r1 = fwd.resolve(&q(0xABCD, "secure.test")).unwrap();
    assert_eq!(r1.header.id, 0xABCD);
    assert_eq!(r1.answers.len(), 1);
    match &r1.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, Ipv4Addr::new(3, 3, 3, 3)),
        o => panic!("A 기대, {o:?}"),
    }

    let r2 = fwd.resolve(&q(0x1111, "again.test")).unwrap();
    assert_eq!(r2.header.id, 0x1111);
    assert_eq!(r2.answers.len(), 1);
}

#[test]
fn dot_offers_the_groups_the_key_exchange_policy_allows() {
    let (addr, groups) = crate::testing::client_hello_groups_recorder();
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "dns.test")],
        Duration::from_secs(5),
    );
    for policy in [
        KeyExchangePolicy::PreferHybrid,
        KeyExchangePolicy::RequireHybrid,
    ] {
        crate::trust::set_key_exchange_policy(policy);
        assert!(fwd.resolve(&q(1, "a.test")).is_err());
        let offered: Vec<Vec<u16>> = groups.try_iter().collect();
        assert!(!offered.is_empty(), "ClientHello 가 오지 않았습니다");
        for groups in offered {
            assert_eq!(groups, policy.groups(), "{policy:?}");
        }
    }
}

#[test]
fn dot_does_not_reuse_a_connection_made_under_another_key_exchange_policy() {
    let (addr, trust, accepts, _) = dot_server_ex(Ipv4Addr::new(9, 9, 9, 9));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    fwd.resolve(&q(1, "a.test")).unwrap();
    crate::trust::set_key_exchange_policy(KeyExchangePolicy::RequireHybrid);
    fwd.resolve(&q(2, "b.test")).unwrap();
    fwd.resolve(&q(3, "c.test")).unwrap();
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        2,
        "정책이 바뀐 뒤에 이전 연결을 다시 썼거나, 바뀐 정책의 연결을 다시 쓰지 않았습니다"
    );
}

#[test]
/// A kept connection would go on leaving from the old address after `query_source` changed.
fn dot_does_not_reuse_a_connection_from_another_source() {
    let (addr, trust, accepts, _) = dot_server_ex(Ipv4Addr::new(8, 8, 4, 4));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    fwd.resolve(&q(1, "a.test")).unwrap();
    let trial = crate::trial_query_source(Some(Ipv4Addr::LOCALHOST), None);
    fwd.resolve(&q(2, "b.test")).unwrap();
    drop(trial);
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        2,
        "다른 주소에서 연 연결을 다시 썼습니다"
    );
}

#[test]
fn dot_resumes_the_session_after_the_server_ended_the_kept_connection() {
    let upstream = dot_upstream(Ipv4Addr::new(7, 7, 7, 7), Script::Ends);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(upstream.addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(upstream.trust);

    fwd.resolve(&q(0x1, "a.test")).unwrap();
    let r = fwd.resolve(&q(0x2, "b.test")).unwrap();
    assert_eq!(r.answers.len(), 1);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
    assert_eq!(
        upstream.signatures.load(Ordering::Relaxed),
        1,
        "두 번째 연결은 TLS 1.3 PSK-DHE 재개라 인증서 서명이 없어야 함"
    );
}

#[test]
/// A kept connection may have died while idle, so the query it lost goes to a new one.
fn dot_query_lost_on_a_kept_connection_is_asked_again() {
    let upstream = dot_upstream(Ipv4Addr::new(7, 7, 7, 8), Script::FirstOnly);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(upstream.addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(upstream.trust);

    fwd.resolve(&q(0x1, "a.test")).unwrap();
    assert_eq!(fwd.resolve(&q(0x2, "b.test")).unwrap().header.id, 0x2);
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
}

#[test]
/// A connection opened for the query that loses it shows the server failing: asking again
/// would only cost the server another connection and handshake.
fn dot_query_lost_on_a_new_connection_is_not_asked_again() {
    let upstream = dot_upstream(Ipv4Addr::new(7, 7, 7, 9), Script::Drops);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(upstream.addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(upstream.trust);
    assert!(fwd.resolve(&q(0x1, "a.test")).is_err());
    assert_eq!(
        upstream.accepts.load(Ordering::Relaxed),
        1,
        "새 연결이 잃은 질의를 다시 물었습니다"
    );
}

#[test]
/// Closing TCP without an alert leaves the server unable to tell a rejection from a connection
/// cut on the way.
fn dot_revocation_rejection_is_reported_to_the_server() {
    let (addr, trust, reads) = crate::testing::tls_first_read_recorder(b"dot");
    crate::trust::set_revocation_hook(Box::new(|_, host| {
        if host == "dns.test" {
            Err("폐기됨".to_string())
        } else {
            Ok(())
        }
    }));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    let res = fwd.resolve(&q(1, "x.test"));
    crate::trust::clear_revocation_hook();
    assert!(
        res.is_err(),
        "폐기 확인이 거부한 서버의 답을 받아들였습니다"
    );
    let read = reads
        .recv_timeout(Duration::from_secs(10))
        .expect("서버가 핸드셰이크를 마치지 못했습니다");
    assert_eq!(
        read,
        Err(onetdns_tls::TlsError::PeerAlert {
            level: 2,
            description: 46
        }),
        "certificate_unknown 치명 경고가 아닙니다"
    );
}

#[test]
fn dot_rejects_wrong_server_name() {
    let (addr, trust) = dot_server(Ipv4Addr::new(4, 4, 4, 4));

    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "evil.test")],
        Duration::from_secs(3),
    )
    .with_trust(trust);
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
}

#[test]
fn dot_rejects_untrusted_cert() {
    let (addr, _trust) = dot_server(Ipv4Addr::new(5, 5, 5, 5));

    let fwd = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "dns.test")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
}

#[test]
/// A stricter trust policy must not reuse connections or sessions from before.
fn dot_cache_is_scoped_to_trust_policy() {
    let (addr, trust) = dot_server(Ipv4Addr::new(5, 5, 5, 6));
    let trusted = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "dns.test")],
        Duration::from_secs(3),
    )
    .with_trust(trust);
    trusted.resolve(&q(1, "trusted.test")).unwrap();

    let untrusted = Forwarder::with_upstreams(
        vec![Upstream::dot(addr, "dns.test")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(untrusted.resolve(&q(2, "must-reverify.test")).is_err());
}

fn via(proxy: Socks5Proxy, port: u16, server_name: &str) -> Upstream {
    Upstream::dot_via(Arc::new(proxy), "dns.test", port, server_name)
}

fn named(addr: SocketAddr) -> [(&'static str, IpAddr); 1] {
    [("dns.test", addr.ip())]
}

#[test]
/// Nothing on this machine can resolve dns.test, so an answer means the proxy did.
fn dot_through_socks5_lets_the_proxy_resolve_the_name() {
    let (addr, trust, accepts, _signatures) = dot_server_ex(Ipv4Addr::new(9, 9, 9, 1));
    let proxy = proxy::spawn(Mode::Open, &named(addr));
    let fwd = Forwarder::with_upstreams(
        vec![via(Socks5Proxy::new(proxy.addr), addr.port(), "dns.test")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    for id in [1, 2] {
        let response = fwd.resolve(&q(id, "proxied.test")).unwrap();
        assert_eq!(response.header.id, id);
        assert_eq!(response.answers.len(), 1);
    }
    assert_eq!(
        proxy.requests(),
        [Request {
            atyp: 3,
            host: "dns.test".into(),
            port: addr.port()
        }],
        "the second query should reuse the pooled tunnel"
    );
    assert_eq!(accepts.load(Ordering::Relaxed), 1);
}

#[test]
fn dot_through_socks5_authenticates_with_the_configured_credentials() {
    let (addr, trust, accepts, _signatures) = dot_server_ex(Ipv4Addr::new(9, 9, 9, 2));
    let proxy = proxy::spawn(Mode::Password("user", "secret"), &named(addr));
    let resolve = |proxy_config: Socks5Proxy| {
        Forwarder::with_upstreams(
            vec![via(proxy_config, addr.port(), "dns.test")],
            Duration::from_secs(5),
        )
        .with_trust(trust.clone())
        .resolve(&q(7, "x.test"))
    };

    let anonymous = resolve(Socks5Proxy::new(proxy.addr)).unwrap_err();
    assert!(
        anonymous
            .to_string()
            .contains("requires a user name and password"),
        "{anonymous}"
    );
    let wrong =
        resolve(Socks5Proxy::new(proxy.addr).with_credentials("user", "wrong".into())).unwrap_err();
    assert!(
        wrong
            .to_string()
            .contains("rejected the user name or password"),
        "{wrong}"
    );
    assert!(!wrong.to_string().contains("wrong"), "{wrong}");
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        0,
        "the proxy connected an unauthenticated client"
    );

    let answer =
        resolve(Socks5Proxy::new(proxy.addr).with_credentials("user", "secret".into())).unwrap();
    assert_eq!(answer.answers.len(), 1);
    assert_eq!(accepts.load(Ordering::Relaxed), 1);
}

#[test]
fn dot_through_socks5_reports_a_refused_connection() {
    let proxy = proxy::spawn(Mode::Refuse(5), &[]);
    let fwd = Forwarder::with_upstreams(
        vec![via(Socks5Proxy::new(proxy.addr), 853, "dns.test")],
        Duration::from_secs(5),
    );
    let error = fwd.resolve(&q(1, "x.test")).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("the destination refused the connection"),
        "{error}"
    );
}

#[test]
fn dot_through_socks5_still_checks_the_certificate_name() {
    let (addr, trust) = dot_server(Ipv4Addr::new(9, 9, 9, 3));
    let proxy = proxy::spawn(Mode::Open, &named(addr));
    let fwd = Forwarder::with_upstreams(
        vec![via(Socks5Proxy::new(proxy.addr), addr.port(), "evil.test")],
        Duration::from_secs(3),
    )
    .with_trust(trust);
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
}

#[test]
fn dot_through_socks5_reconnects_with_session_resumption() {
    let upstream = dot_upstream(Ipv4Addr::new(9, 9, 9, 4), Script::Ends);
    let proxy = proxy::spawn(Mode::Open, &named(upstream.addr));
    let fwd = Forwarder::with_upstreams(
        vec![via(
            Socks5Proxy::new(proxy.addr),
            upstream.addr.port(),
            "dns.test",
        )],
        Duration::from_secs(5),
    )
    .with_trust(upstream.trust);

    fwd.resolve(&q(1, "a.test")).unwrap();
    assert_eq!(fwd.resolve(&q(2, "b.test")).unwrap().answers.len(), 1);
    assert_eq!(
        proxy.requests().len(),
        2,
        "서버가 끝낸 터널을 새 터널로 바꾸지 않았습니다"
    );
    assert_eq!(upstream.accepts.load(Ordering::Relaxed), 2);
    assert_eq!(
        upstream.signatures.load(Ordering::Relaxed),
        1,
        "새 터널에서 TLS 세션을 재개하지 않았습니다"
    );
}
