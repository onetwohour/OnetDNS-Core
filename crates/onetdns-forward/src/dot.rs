//! DNS over TLS upstream (RFC 7858). Connections are kept in a thread-local pool; a handshake per
//! query would make DoT far slower than plain DNS.

use std::cell::RefCell;
use std::time::{Duration, Instant};

use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::{BoundedMap, Uptime};
use onetdns_proto::Message;
use onetdns_tls::{
    client_handshake, ClientConfig, KeyExchangePolicy, TlsConnection, TlsSession, TrustStore,
};

use crate::upstream::Endpoint;
use crate::{validate_response, ForwardError};

pub(crate) struct DotConn {
    tcp: DeadlineTcp,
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

    pub(crate) fn new(tcp: DeadlineTcp, tls: TlsConnection) -> Self {
        Self {
            tcp,
            tls,
            buf: Vec::new(),
            last_used: Uptime::now(),
        }
    }
}

thread_local! {
    static POOL: RefCell<BoundedMap<(Endpoint, String, crate::trust::TlsCacheScope), DotConn>> =
        RefCell::new(BoundedMap::new(MAX_POOLED_CONNECTIONS));
    /// Recent sessions for resuming dropped connections with PSK-DHE.
    static SESSIONS: RefCell<BoundedMap<(Endpoint, String, crate::trust::TlsCacheScope), TlsSession>> =
        RefCell::new(BoundedMap::new(MAX_CACHED_SESSIONS));
}

const MAX_POOLED_CONNECTIONS: usize = 256;
const MAX_CACHED_SESSIONS: usize = 64;

/// Tries a kept connection first with a short deadline, so a dead one does not use up the budget
/// before moving to a new connection.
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
        let key = (
            endpoint.clone(),
            server_name.to_string(),
            crate::trust::tls_cache_scope(trust),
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

        for attempt in 0..2 {
            let reused = { pool.borrow().contains_key(&key) };
            if !reused {
                let session = SESSIONS.with(|sessions| sessions.borrow().peek(&key).cloned());
                let key_exchange = key.2.key_exchange();
                let c = connect(
                    endpoint,
                    server_name,
                    deadline,
                    trust,
                    key_exchange,
                    session,
                )?;
                pool.borrow_mut().put(key.clone(), c);
            }
            let rt_deadline = if reused && attempt == 0 {
                crate::deadline::bounded_first_try(deadline)
            } else {
                deadline
            };
            let (res, session) = {
                let mut p = pool.borrow_mut();
                let conn = p.get_mut(&key).expect("Just inserted");
                let r = roundtrip(conn, wire, wire_id, request, rt_deadline);
                if r.is_ok() {
                    conn.last_used = Uptime::now();
                }
                (r, conn.tls.take_sessions().pop())
            };
            if let Some(session) = session {
                SESSIONS.with(|sessions| sessions.borrow_mut().put(key.clone(), session));
            }
            match res {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    pool.borrow_mut().pop(&key);
                    if reused && attempt == 0 {
                        onetdns_core::debug!(event = "forward.conn_retry",
                            transport = "dot",
                            addr = %endpoint,
                            reason = ?e,
                            "Could not reuse the existing connection; retrying on a new one"
                        );
                    }
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(ForwardError::Timeout)
    })
}

/// Calls the revocation hook right after the TLS handshake, before a query is sent; the other order
/// would send the query to a server with a revoked certificate. A certificate the hook rejects is
/// reported to the server with a fatal alert, as when TLS rejects it.
fn connect(
    endpoint: &Endpoint,
    server_name: &str,
    deadline: Instant,
    trust: &TrustStore,
    key_exchange: KeyExchangePolicy,
    session: Option<TlsSession>,
) -> Result<DotConn, ForwardError> {
    let mut tcp = crate::connect::connect_stream(endpoint, deadline)?;
    let cfg = ClientConfig {
        server_name: server_name.to_string(),
        verify_name: true,
        roots: Some(trust.clone()),
        alpn: vec![b"dot".to_vec()],
        session,
        key_exchange,
        ..Default::default()
    };
    let mut tls = client_handshake(&mut tcp, &cfg).map_err(|e| {
        crate::note_upstream_connect_failure("dot", endpoint, server_name, &e);
        ForwardError::Io(format!("DoT handshake failed: {e}"))
    })?;
    if !tls.is_resumed() {
        crate::trust::check_revocation(tls.verified_chain(), server_name)
            .inspect_err(|_| tls.reject_peer_certificate(&mut tcp))?;
    }
    Ok(DotConn::new(tcp, tls))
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
fn tls_io(_e: onetdns_tls::TlsError) -> ForwardError {
    ForwardError::Io("I/O error on the DoT TLS connection".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use onetdns_proto::{Name, RData, Record, RecordType};
    use onetdns_tls::ServerResumption;
    use onetdns_tls::{server_handshake, signer_from_pkcs8_der, ServerConfig as TlsServerConfig};

    use crate::forwarder::Forwarder;
    use crate::socks5::test_proxy::{self, Mode, Request};
    use crate::upstream::Upstream;
    use crate::Socks5Proxy;

    fn dot_server(ip: Ipv4Addr) -> (SocketAddr, Arc<TrustStore>) {
        let (addr, trust, _accepts, _signatures) = dot_server_ex(ip);
        (addr, trust)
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
        let ck = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
        let cert_der = ck.cert.der().to_vec();
        let key_der = ck.key_pair.serialize_der();
        let trust = Arc::new(TrustStore::from_ders([cert_der.as_slice()]));
        let (scheme, sign) = signer_from_pkcs8_der(&key_der).unwrap();
        let signatures = Arc::new(AtomicUsize::new(0));
        let signatures_for_signer = Arc::clone(&signatures);
        let counted_sign = Arc::new(move |content: &[u8]| {
            signatures_for_signer.fetch_add(1, Ordering::Relaxed);
            sign(content)
        });
        let server_cfg = Arc::new(TlsServerConfig {
            cert_chain: vec![cert_der],
            sign_scheme: scheme,
            sign: counted_sign,
            alpn: vec![b"dot".to_vec()],
            client_ca: None,
            resumption: Some(ServerResumption::secure_default()),
            key_exchange: Default::default(),
        });

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_ret = accepts.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                accepts.fetch_add(1, Ordering::Relaxed);
                let cfg = server_cfg.clone();
                thread::spawn(move || {
                    let Ok(mut conn) = server_handshake(&mut s, &cfg) else {
                        return;
                    };
                    let mut buf: Vec<u8> = Vec::new();
                    loop {
                        if !fill(&mut conn, &mut s, &mut buf, 2) {
                            return;
                        }
                        let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
                        buf.drain(..2);
                        if !fill(&mut conn, &mut s, &mut buf, len) {
                            return;
                        }
                        let q: Vec<u8> = buf.drain(..len).collect();
                        let Ok(req) = Message::parse(&q) else { return };
                        let mut m = Message::default();
                        m.header.id = req.header.id;
                        m.header.response = true;
                        m.header.recursion_available = true;
                        m.questions = req.questions.clone();
                        if let Some(qq) = req.questions.first() {
                            m.answers
                                .push(Record::new(qq.name.clone(), 60, RData::A(ip)));
                        }
                        let out = m.try_encode().unwrap();
                        let mut framed = (out.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&out);
                        if conn.write_app(&mut s, &framed).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, trust, accepts_ret, signatures)
    }

    fn fill(conn: &mut TlsConnection, s: &mut TcpStream, buf: &mut Vec<u8>, n: usize) -> bool {
        while buf.len() < n {
            match conn.read_app(s) {
                Ok(c) if !c.is_empty() => buf.extend_from_slice(&c),
                _ => return false,
            }
        }
        true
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
        use onetdns_tls::msg::consts::{SECP256R1, X25519, X25519MLKEM768};

        let (addr, groups) = crate::testing::client_hello_groups_recorder();
        let fwd = Forwarder::with_upstreams(
            vec![Upstream::dot(addr, "dns.test")],
            Duration::from_secs(5),
        );
        let offered = |policy| {
            crate::trust::set_key_exchange_policy(policy);
            assert!(fwd.resolve(&q(1, "a.test")).is_err());
            let offered: Vec<Vec<u16>> = groups.try_iter().collect();
            assert!(!offered.is_empty(), "ClientHello 가 오지 않았습니다");
            offered
        };
        for groups in offered(KeyExchangePolicy::PreferHybrid) {
            assert_eq!(groups, [X25519MLKEM768, X25519, SECP256R1]);
        }
        for groups in offered(KeyExchangePolicy::RequireHybrid) {
            assert_eq!(groups, [X25519MLKEM768]);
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
