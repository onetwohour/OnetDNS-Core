//! DNS over TLS upstream (RFC 7858). Connections are kept in a thread-local pool; a handshake per
//! query would make DoT far slower than plain DNS.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use onetdns_core::{BoundedMap, Uptime};
use onetdns_proto::Message;
use onetdns_tls::{ClientConfig, TlsConnection, TlsSession, TrustStore};

use crate::connect::{connect_tls, Connected, TlsFailure, TlsKey, UpstreamTcp};
use crate::trust::{tls_cache_scope, RevocationCheck};
use crate::upstream::Endpoint;
use crate::{validate_response, ForwardError};

pub(crate) struct DotConn {
    tcp: UpstreamTcp,
    tls: TlsConnection,

    /// Lives with the connection, so it is not reallocated per query.
    buf: Vec<u8>,

    /// Servers drop idle connections in real time, so this counts time spent suspended.
    last_used: Uptime,
}

impl DotConn {
    pub(crate) fn open(&self) -> bool {
        crate::idle::peer_open(self.tcp.get_ref())
    }

    pub(crate) fn new(tcp: UpstreamTcp, tls: TlsConnection) -> Self {
        Self {
            tcp,
            tls,
            buf: Vec::new(),
            last_used: Uptime::now(),
        }
    }
}

thread_local! {
    static POOL: RefCell<crate::connect::SourcedPool<TlsKey, DotConn>> =
        RefCell::new(crate::connect::SourcedPool::new(MAX_POOLED_CONNECTIONS));
    /// Recent sessions for resuming dropped connections with PSK-DHE.
    static SESSIONS: RefCell<BoundedMap<TlsKey, TlsSession>> =
        RefCell::new(BoundedMap::new(MAX_CACHED_SESSIONS));
}

const MAX_POOLED_CONNECTIONS: usize = 256;
const MAX_CACHED_SESSIONS: usize = 64;

/// The session this thread kept for resuming a connection to `key`.
pub(crate) fn kept_session(key: &TlsKey) -> Option<TlsSession> {
    SESSIONS.with(|sessions| sessions.borrow().peek(key).cloned())
}

/// Keeps the newest session `tls` received, for this thread's next connection to `key`.
pub(crate) fn keep_session(key: &TlsKey, tls: &mut TlsConnection) {
    if let Some(session) = tls.take_session() {
        SESSIONS.with(|sessions| sessions.borrow_mut().put(key.clone(), session));
    }
}

/// Tries a kept connection first with a short deadline, so a dead one does not use up the budget
/// before moving to a new connection. A failed connection leaves the pool. The query is asked
/// once more on a new one if the failed one was kept from before, as [`Lost::asks_again`] has it;
/// a DoT server cannot leave a query unprocessed.
///
/// [`Lost::asks_again`]: crate::Lost::asks_again
pub(crate) fn exchange(
    endpoint: &Endpoint,
    server_name: &str,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    timeout: Duration,
    trust: &TrustStore,
) -> Result<Message, ForwardError> {
    let deadline = crate::deadline::deadline_after(timeout);
    POOL.with(|pool| {
        pool.borrow_mut().retire_moved();
        let key = (
            endpoint.clone(),
            server_name.to_string(),
            tls_cache_scope(trust),
        );

        let idle = { pool.borrow().peek(&key).map(|c| c.last_used.elapsed()) };
        if idle.is_some_and(|idle| idle >= crate::deadline::tcp_idle_reuse_max()) {
            pool.borrow_mut().pop(&key);
            onetdns_core::debug!(event = "forward.conn_idle_closed",
                transport = "dot",
                addr = %endpoint,
                idle_ms = idle.unwrap_or_default().as_millis() as u64,
                "Closed an idle pooled connection"
            );
        }

        loop {
            let reused = { pool.borrow().contains_key(&key) };
            if !reused {
                let revocation = RevocationCheck::current();
                let (tcp, tls, _) =
                    connect(&key, trust, &revocation, kept_session(&key), deadline)?;
                pool.borrow_mut().put(key.clone(), DotConn::new(tcp, tls));
            }
            let rt_deadline = if reused {
                crate::deadline::bounded_first_try(deadline)
            } else {
                deadline
            };
            let res = {
                let mut p = pool.borrow_mut();
                let conn = p.get_mut(&key).expect("Just inserted");
                let r = roundtrip(conn, wire, wire_id, request, rt_deadline);
                if r.is_ok() {
                    conn.last_used = Uptime::now();
                }
                keep_session(&key, &mut conn.tls);
                r
            };
            let error = match res {
                Ok(resp) => return Ok(resp),
                Err(error) => error,
            };
            pool.borrow_mut().pop(&key);
            if !reused {
                return Err(error);
            }
            onetdns_core::debug!(event = "forward.conn_retry",
                transport = "dot",
                addr = %endpoint,
                reason = ?error,
                "Could not reuse the existing connection; retrying on a new one"
            );
        }
    })
}

/// Connects to the DoT server `key` names as [`connect_tls`] does.
pub(crate) fn connect(
    key: &TlsKey,
    trust: &TrustStore,
    revocation: &RevocationCheck,
    session: Option<TlsSession>,
    deadline: Instant,
) -> Result<Connected, ForwardError> {
    let (endpoint, server_name, scope) = key;
    let cfg = ClientConfig {
        server_name: server_name.clone(),
        verify_name: true,
        roots: Some(trust.clone()),
        alpn: vec![b"dot".to_vec()],
        session,
        key_exchange: scope.key_exchange(),
        ..Default::default()
    };
    connect_tls(endpoint, &cfg, revocation, deadline).map_err(|failure| match failure {
        TlsFailure::Handshake(e) => {
            crate::note_upstream_connect_failure("dot", endpoint, server_name, &e);
            ForwardError::Io(format!("DoT handshake failed: {e}"))
        }
        TlsFailure::Tcp(e) | TlsFailure::Revoked(e) => e,
    })
}

/// 2-byte length framing.
pub(crate) fn roundtrip(
    conn: &mut DotConn,
    wire: &[u8],
    wire_id: u16,
    request: &Message,
    deadline: Instant,
) -> Result<Message, ForwardError> {
    if wire.len() > 0xffff {
        return Err(ForwardError::BadResponse);
    }
    let mut framed = Vec::with_capacity(2 + wire.len());
    framed.extend_from_slice(&(wire.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire);
    conn.tcp.set_deadline(deadline);
    conn.tls.write_app(&mut conn.tcp, &framed).map_err(tls_io)?;

    let lenb = read_n(conn, 2, deadline)?;
    let rlen = u16::from_be_bytes([lenb[0], lenb[1]]) as usize;
    let rbuf = read_n(conn, rlen, deadline)?;
    let resp = Message::parse(&rbuf).map_err(|_| ForwardError::BadResponse)?;
    validate_response(request, &resp, Some(wire_id))?;
    Ok(resp)
}

fn read_n(conn: &mut DotConn, n: usize, deadline: Instant) -> Result<Vec<u8>, ForwardError> {
    while conn.buf.len() < n {
        conn.tcp.set_deadline(deadline);
        let chunk = conn.tls.read_app(&mut conn.tcp).map_err(tls_io)?;
        if chunk.is_empty() {
            return Err(ForwardError::Io("DoT server closed the connection".into()));
        }
        conn.buf.extend_from_slice(&chunk);
    }
    let out = conn.buf[..n].to_vec();
    conn.buf.drain(..n);
    Ok(out)
}

/// Keeps the detailed reason inside: if which check failed showed in the response, a peer could use
/// it as an oracle.
pub(crate) fn tls_io(_e: onetdns_tls::TlsError) -> ForwardError {
    ForwardError::Io("I/O error on the DoT TLS connection".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use onetdns_proto::{Name, RData, RecordType};
    use onetdns_tls::KeyExchangePolicy;

    use crate::forwarder::Forwarder;
    use crate::socks5::test_proxy::{self, Mode, Request};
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
    fn dot_drops_idle_pooled_connection() {
        crate::deadline::set_reuse_caps_for_test(
            Duration::from_millis(1500),
            Duration::from_millis(30),
        );
        let (addr, trust, accepts, signatures) = dot_server_ex(Ipv4Addr::new(7, 7, 7, 7));
        let fwd = Forwarder::with_upstreams(
            vec![Upstream::dot(addr, "dns.test")],
            Duration::from_secs(5),
        )
        .with_trust(trust);

        fwd.resolve(&q(0x1, "a.test")).unwrap();
        std::thread::sleep(Duration::from_millis(45));
        let r = fwd.resolve(&q(0x2, "b.test")).unwrap();
        assert_eq!(r.answers.len(), 1);
        assert_eq!(
            accepts.load(Ordering::Relaxed),
            2,
            "유휴 초과 → 재사용 대신 새 TCP 연결"
        );
        assert_eq!(
            signatures.load(Ordering::Relaxed),
            1,
            "두 번째 연결은 TLS 1.3 PSK-DHE 재개라 인증서 서명이 없어야 함"
        );
        crate::deadline::clear_reuse_caps_for_test();
    }

    #[test]
    /// A kept connection may have died while idle, so the query it lost goes to a new one.
    fn dot_query_lost_on_a_kept_connection_is_asked_again() {
        crate::deadline::set_reuse_caps_for_test(
            Duration::from_millis(200),
            Duration::from_secs(60),
        );
        let upstream = dot_upstream(Ipv4Addr::new(7, 7, 7, 8), Script::FirstOnly);
        let fwd = Forwarder::with_upstreams(
            vec![Upstream::dot(upstream.addr, "dns.test")],
            Duration::from_secs(5),
        )
        .with_trust(upstream.trust);

        fwd.resolve(&q(0x1, "a.test")).unwrap();
        let second = fwd.resolve(&q(0x2, "b.test"));
        crate::deadline::clear_reuse_caps_for_test();
        assert_eq!(second.unwrap().header.id, 0x2);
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
        let proxy = test_proxy::spawn(Mode::Open, &named(addr));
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
        let proxy = test_proxy::spawn(Mode::Password("user", "secret"), &named(addr));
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
        let wrong = resolve(Socks5Proxy::new(proxy.addr).with_credentials("user", "wrong".into()))
            .unwrap_err();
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
            resolve(Socks5Proxy::new(proxy.addr).with_credentials("user", "secret".into()))
                .unwrap();
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(accepts.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn dot_through_socks5_reports_a_refused_connection() {
        let proxy = test_proxy::spawn(Mode::Refuse(5), &[]);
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
        let proxy = test_proxy::spawn(Mode::Open, &named(addr));
        let fwd = Forwarder::with_upstreams(
            vec![via(Socks5Proxy::new(proxy.addr), addr.port(), "evil.test")],
            Duration::from_secs(3),
        )
        .with_trust(trust);
        assert!(fwd.resolve(&q(1, "x.test")).is_err());
    }

    #[test]
    fn dot_through_socks5_reconnects_with_session_resumption() {
        crate::deadline::set_reuse_caps_for_test(
            Duration::from_millis(1500),
            Duration::from_millis(30),
        );
        let (addr, trust, accepts, signatures) = dot_server_ex(Ipv4Addr::new(9, 9, 9, 4));
        let proxy = test_proxy::spawn(Mode::Open, &named(addr));
        let fwd = Forwarder::with_upstreams(
            vec![via(Socks5Proxy::new(proxy.addr), addr.port(), "dns.test")],
            Duration::from_secs(5),
        )
        .with_trust(trust);

        fwd.resolve(&q(1, "a.test")).unwrap();
        std::thread::sleep(Duration::from_millis(45));
        assert_eq!(fwd.resolve(&q(2, "b.test")).unwrap().answers.len(), 1);
        crate::deadline::clear_reuse_caps_for_test();
        assert_eq!(
            proxy.requests().len(),
            2,
            "the idle tunnel should be replaced"
        );
        assert_eq!(accepts.load(Ordering::Relaxed), 2);
        assert_eq!(
            signatures.load(Ordering::Relaxed),
            1,
            "the new tunnel should resume the TLS session"
        );
    }
}
