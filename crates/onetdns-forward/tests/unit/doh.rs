use super::*;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::thread;

use std::sync::atomic::{AtomicBool, Ordering};

use onetdns_proto::{Name, RData, RecordType};

use crate::forwarder::Forwarder;
use crate::testing::answer_for;
use crate::testing::proxy::{self, Mode, Request};
use crate::testing::tls::{doh_upstream, DohReply, TlsUpstream};
use crate::upstream::Upstream;
use crate::Socks5Proxy;

fn doh_server(ip: Ipv4Addr) -> (SocketAddr, Arc<TrustStore>) {
    let upstream = doh_server_ex(ip, false);
    (upstream.addr, upstream.trust)
}

/// Answers each query with an A record of `ip`; a `one_shot` server hangs after the first
/// answer on a connection.
fn doh_server_ex(ip: Ipv4Addr, one_shot: bool) -> TlsUpstream {
    doh_upstream(move |query| {
        let answer = answer_for(query, ip);
        if one_shot {
            DohReply::LastAnswer(answer)
        } else {
            DohReply::Answer(answer)
        }
    })
}

fn q(id: u16, name: &str) -> Message {
    Message::query(id, Name::from_str(name).unwrap(), RecordType::A)
}

#[test]
fn doh_forward_verified_and_reuses_connection() {
    let (addr, trust) = doh_server(Ipv4Addr::new(3, 3, 3, 3));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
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
/// Closing TCP without an alert leaves the server unable to tell a rejection from a connection
/// cut on the way.
fn doh_revocation_rejection_is_reported_to_the_server() {
    let (addr, trust, reads) = crate::testing::tls_first_read_recorder(b"h2");
    crate::trust::set_revocation_hook(Box::new(|_, host| {
        if host == "dns.test" {
            Err("폐기됨".to_string())
        } else {
            Ok(())
        }
    }));
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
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
fn doh_idle_alive_connection_is_reused() {
    let TlsUpstream {
        addr,
        trust,
        accepts,
        ..
    } = doh_server_ex(Ipv4Addr::new(7, 7, 7, 7), false);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    fwd.resolve(&q(0x1, "a.test")).unwrap();
    std::thread::sleep(Duration::from_millis(120));
    let r = fwd.resolve(&q(0x2, "b.test")).unwrap();
    assert_eq!(r.answers.len(), 1);
    assert_eq!(accepts.load(Ordering::Relaxed), 1, "유휴 후에도 재사용");
}

#[test]
fn doh_reused_zombie_fails_fast_then_reconnects() {
    let TlsUpstream {
        addr,
        trust,
        accepts,
        signatures,
        ..
    } = doh_server_ex(Ipv4Addr::new(8, 8, 8, 8), true);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    fwd.resolve(&q(0x1, "first.test")).unwrap();
    assert_eq!(accepts.load(Ordering::Relaxed), 1);

    let start = Instant::now();
    let r = fwd.resolve(&q(0x2, "second.test")).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(r.answers.len(), 1);
    assert_eq!(r.header.id, 0x2);
    assert_eq!(accepts.load(Ordering::Relaxed), 2, "좀비 실패 후 새 연결");
    assert_eq!(
        signatures.load(Ordering::Relaxed),
        1,
        "재접속은 TLS 1.3 PSK-DHE 재개라 인증서 서명이 없어야 함"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "5초 데드라인을 소진하지 않아야 함: {elapsed:?}"
    );
}

#[test]
/// A connection opened for the query that loses it shows the server failing: asking again
/// would only cost the server another connection and handshake.
fn doh_query_lost_on_a_new_connection_is_not_asked_again() {
    let TlsUpstream {
        addr,
        trust,
        accepts,
        ..
    } = doh_upstream(|query| {
        let other = q(query.header.id, "other.test");
        DohReply::Answer(answer_for(&other, Ipv4Addr::new(8, 8, 4, 4)))
    });
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    assert!(fwd.resolve(&q(0x1, "asked.test")).is_err());
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        1,
        "새 연결이 잃은 질의를 다시 물었습니다"
    );
}

#[test]
/// The server processed nothing of the query, so a new connection may still answer it.
fn doh_query_left_unprocessed_on_a_new_connection_is_asked_again() {
    let refused = AtomicBool::new(false);
    let TlsUpstream {
        addr,
        trust,
        accepts,
        ..
    } = doh_upstream(move |query| {
        if refused.swap(true, Ordering::Relaxed) {
            DohReply::Answer(answer_for(query, Ipv4Addr::new(8, 8, 4, 4)))
        } else {
            DohReply::Refuse
        }
    });
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);
    assert_eq!(fwd.resolve(&q(0x1, "again.test")).unwrap().header.id, 0x1);
    assert_eq!(accepts.load(Ordering::Relaxed), 2);
}

#[test]
/// The PING ahead of the query is acknowledged before the server works on the query, so an
/// answer that takes longer than a dead connection is given still comes on the connection.
fn doh_slow_answer_arrives_on_the_same_connection() {
    let ip = Ipv4Addr::new(8, 8, 4, 4);
    let TlsUpstream {
        addr,
        trust,
        accepts,
        ..
    } = doh_upstream(move |query| {
        let name = query.questions.first().map(|q| q.name.to_string());
        if name.is_some_and(|name| name.starts_with("slow.")) {
            thread::sleep(Duration::from_millis(800));
        }
        DohReply::Answer(answer_for(query, ip))
    });
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
        Duration::from_secs(5),
    )
    .with_trust(trust);

    fwd.resolve(&q(0x1, "first.test")).unwrap();
    let r = fwd.resolve(&q(0x2, "slow.test")).unwrap();
    assert_eq!(r.answers.len(), 1);
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        1,
        "답이 늦은 연결을 버리고 새 연결로 다시 물었습니다"
    );
}

#[test]
fn doh_rejects_wrong_server_name() {
    let (addr, trust) = doh_server(Ipv4Addr::new(4, 4, 4, 4));

    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "evil.test", "/dns-query")],
        Duration::from_secs(3),
    )
    .with_trust(trust);
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
}

#[test]
fn doh_rejects_untrusted_cert() {
    let (addr, _trust) = doh_server(Ipv4Addr::new(5, 5, 5, 5));

    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
}

#[test]
/// A stricter trust policy must not reuse connections or sessions from before.
fn doh_cache_is_scoped_to_trust_policy() {
    let (addr, trust) = doh_server(Ipv4Addr::new(5, 5, 5, 6));
    let trusted = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
        Duration::from_secs(3),
    )
    .with_trust(trust);
    trusted.resolve(&q(1, "trusted.test")).unwrap();

    let untrusted = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/dns-query")],
        Duration::from_secs(3),
    )
    .with_trust(Arc::new(TrustStore::empty()));
    assert!(untrusted.resolve(&q(2, "must-reverify.test")).is_err());
}

#[test]
fn doh_bad_path_is_error() {
    let (addr, trust) = doh_server(Ipv4Addr::new(6, 6, 6, 6));

    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(addr, "dns.test", "/wrong")],
        Duration::from_secs(3),
    )
    .with_trust(trust);
    assert!(fwd.resolve(&q(1, "x.test")).is_err());
}

#[test]
/// An error status is the server's answer to this query; dropping the connection and resending
/// would repeat the handshake to get the same answer.
fn doh_error_status_fails_only_that_query() {
    let TlsUpstream {
        addr,
        trust,
        accepts,
        ..
    } = doh_server_ex(Ipv4Addr::new(6, 6, 6, 7), false);
    let results = thread::spawn(move || {
        let request = q(1, "page.test");
        let wire = request.try_encode().unwrap();
        [(); 2].map(|()| {
            exchange(
                &Endpoint::Direct(addr),
                "dns.test",
                "/wrong",
                &wire,
                &request,
                Duration::from_secs(5),
                &trust,
            )
        })
    })
    .join()
    .unwrap();
    for result in results {
        assert_eq!(
            result.err(),
            Some(ForwardError::Io("DoH non-200 status: 404".into()))
        );
    }
    assert_eq!(
        accepts.load(Ordering::Relaxed),
        1,
        "오류 상태를 받은 연결을 버리고 새로 맺었습니다"
    );
}

#[test]
/// Nothing on this machine can resolve dns.test, so an answer means the proxy did.
fn doh_through_socks5_lets_the_proxy_resolve_the_name() {
    let TlsUpstream {
        addr,
        trust,
        accepts,
        ..
    } = doh_server_ex(Ipv4Addr::new(9, 9, 8, 1), false);
    let proxy = proxy::spawn(Mode::Open, &[("dns.test", addr.ip())]);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh_via(
            Arc::new(Socks5Proxy::new(proxy.addr)),
            "dns.test",
            addr.port(),
            "dns.test",
            "/dns-query",
        )],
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
fn doh_through_socks5_authenticates_and_sends_an_address_as_an_address() {
    let (addr, trust) = doh_server(Ipv4Addr::new(9, 9, 8, 2));
    let proxy = proxy::spawn(Mode::Password("user", "secret"), &[]);
    let resolve = |password: &str| {
        Forwarder::with_upstreams(
            vec![Upstream::doh_via(
                Arc::new(Socks5Proxy::new(proxy.addr).with_credentials("user", password.into())),
                "127.0.0.1",
                addr.port(),
                "dns.test",
                "/dns-query",
            )],
            Duration::from_secs(5),
        )
        .with_trust(trust.clone())
        .resolve(&q(3, "x.test"))
    };

    let wrong = resolve("wrong").unwrap_err();
    assert!(
        wrong
            .to_string()
            .contains("rejected the user name or password"),
        "{wrong}"
    );
    assert_eq!(resolve("secret").unwrap().answers.len(), 1);
    assert_eq!(
        proxy.requests(),
        [Request {
            atyp: 1,
            host: "127.0.0.1".into(),
            port: addr.port()
        }]
    );
}

#[test]
fn doh_through_socks5_reports_a_refused_connection() {
    let proxy = proxy::spawn(Mode::Refuse(4), &[]);
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh_via(
            Arc::new(Socks5Proxy::new(proxy.addr)),
            "dns.test",
            443,
            "dns.test",
            "/dns-query",
        )],
        Duration::from_secs(5),
    );
    let error = fwd.resolve(&q(1, "x.test")).unwrap_err();
    assert!(error.to_string().contains("host unreachable"), "{error}");
}

#[test]
#[ignore = "네트워크 필요(Cloudflare DoH 실서버)"]
fn doh_live_cloudflare() {
    let fwd = Forwarder::with_upstreams(
        vec![Upstream::doh(
            "1.1.1.1:443".parse().unwrap(),
            "cloudflare-dns.com",
            "/dns-query",
        )],
        Duration::from_secs(5),
    );
    let resp = fwd
        .resolve(&q(0x4242, "example.com"))
        .expect("DoH 질의 성공");
    assert!(resp.header.response);
    assert_eq!(resp.header.id, 0x4242, "업스트림이 요청 ID로 복원");
    assert!(
        resp.answers.iter().any(|r| matches!(r.rdata, RData::A(_))),
        "example.com A 레코드가 최소 1개"
    );
}
