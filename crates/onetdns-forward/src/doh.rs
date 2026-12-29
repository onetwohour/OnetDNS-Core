//! DNS over HTTPS upstream on HTTP/2 (RFC 8484).

use std::cell::RefCell;
use std::time::{Duration, Instant};

use onetdns_core::BoundedMap;
use onetdns_http2::{H2Client, H2Error};
use onetdns_proto::Message;
use onetdns_tls::{ClientConfig, KeyExchangePolicy, TlsSession, TlsStream, TrustStore};

use crate::connect::{connect_tls, TlsFailure, TlsKey, UpstreamTcp};
use crate::trust::RevocationCheck;
use crate::upstream::Endpoint;
use crate::{age_answer, validate_response, ForwardError, Lost};

pub(crate) struct DohConn {
    pub(crate) client: H2Client<TlsStream<UpstreamTcp>>,

    /// Observed round-trip time; sets the PING wait on reuse.
    pub(crate) rtt_hint: Duration,
}

/// The status `peer` answered a request with, why this side gave up that request alone, or the
/// request lost with the connection.
pub(crate) fn status_or_lost(
    peer: &str,
    error: H2Error,
) -> Result<Result<u16, ForwardError>, Lost> {
    let error = match error {
        H2Error::BadStatus(status) => return Ok(Ok(status)),
        H2Error::NoRoom => return Ok(Err(ForwardError::Busy)),
        H2Error::Refused => {
            let error = ForwardError::Io(format!("{peer} left the request unprocessed"));
            return Err(Lost::unprocessed(error));
        }
        H2Error::Closed => ForwardError::Io(format!("{peer} closed the connection")),
        H2Error::Protocol => ForwardError::BadResponse,
        H2Error::Io => ForwardError::Io(format!("I/O error on the {peer} connection")),
    };
    Err(error.into())
}

/// Where opening an HTTP/2 connection over TLS failed.
pub(crate) enum ConnectError {
    Tcp(ForwardError),
    Tls(onetdns_tls::TlsError),
    /// The revocation check refused the certificate.
    Revoked(ForwardError),
    Preface,
}

impl From<TlsFailure> for ConnectError {
    fn from(failure: TlsFailure) -> Self {
        match failure {
            TlsFailure::Tcp(error) => ConnectError::Tcp(error),
            TlsFailure::Handshake(error) => ConnectError::Tls(error),
            TlsFailure::Revoked(error) => ConnectError::Revoked(error),
        }
    }
}

thread_local! {
    static POOL: RefCell<crate::connect::SourcedPool<(Endpoint, String, String, crate::trust::TlsCacheScope), DohConn>> =
        RefCell::new(crate::connect::SourcedPool::new(MAX_POOLED_CONNECTIONS));
    /// Sessions for resuming dropped HTTP/2 connections quickly.
    static SESSIONS: RefCell<BoundedMap<TlsKey, TlsSession>> =
        RefCell::new(BoundedMap::new(MAX_CACHED_SESSIONS));
}

const MAX_POOLED_CONNECTIONS: usize = 256;
const MAX_CACHED_SESSIONS: usize = 64;

/// The session this thread kept for resuming a connection to `key`.
pub(crate) fn kept_session(key: &TlsKey) -> Option<TlsSession> {
    SESSIONS.with(|sessions| sessions.borrow().peek(key).cloned())
}

fn keep(key: &TlsKey, session: TlsSession) {
    SESSIONS.with(|sessions| sessions.borrow_mut().put(key.clone(), session));
}

/// Keeps the newest session `tls` received, for this thread's next connection to `key`.
#[cfg(unix)]
pub(crate) fn keep_session(key: &TlsKey, tls: &mut onetdns_tls::TlsConnection) {
    if let Some(session) = tls.take_session() {
        keep(key, session);
    }
}

/// Sends a PING ahead of the query, giving a two-stage deadline: a dead connection is given up
/// quickly, a live one gets the upstream's resolution time. A failed connection is dropped, and
/// the query asked again as [`with_pooled`] does. An error status from the server leaves the
/// connection in place and is not retried: it is the server's answer, a new connection would not
/// change it, and 429 and 503 also ask clients not to retry at once.
#[allow(clippy::too_many_arguments)]
pub(crate) fn exchange(
    endpoint: &Endpoint,
    server_name: &str,
    path: &str,
    wire: &[u8],
    request: &Message,
    timeout: Duration,
    trust: &TrustStore,
) -> Result<Message, ForwardError> {
    let deadline = crate::deadline::deadline_after(timeout);
    with_pooled(endpoint, server_name, path, deadline, trust, |conn| {
        roundtrip(conn, server_name, path, wire, request, deadline)
    })?
}

/// Runs `roundtrip` on this thread's connection for `endpoint`, `server_name` and `path`. A
/// request `roundtrip` lost takes the connection out of the pool, and is asked once more on a new
/// connection if [`Lost::asks_again`].
pub(crate) fn with_pooled<T>(
    endpoint: &Endpoint,
    server_name: &str,
    path: &str,
    deadline: Instant,
    trust: &TrustStore,
    mut roundtrip: impl FnMut(&mut DohConn) -> Result<T, Lost>,
) -> Result<T, ForwardError> {
    POOL.with(|pool| {
        pool.borrow_mut().retire_moved();
        let scope = crate::trust::tls_cache_scope(trust);
        let key = (
            endpoint.clone(),
            server_name.to_string(),
            path.to_string(),
            scope,
        );
        let session_key = (endpoint.clone(), server_name.to_string(), scope);

        let mut retried = false;
        loop {
            let reused = { pool.borrow().contains_key(&key) };
            if !reused {
                let c = connect_h2(
                    endpoint,
                    server_name,
                    deadline,
                    trust,
                    scope.key_exchange(),
                    kept_session(&session_key),
                )
                .map_err(|error| forward_error(endpoint, server_name, error))?;
                pool.borrow_mut().put(key.clone(), c);
            }
            let (res, session) = {
                let mut p = pool.borrow_mut();
                let conn = p.get_mut(&key).expect("Just inserted");
                let result = roundtrip(conn);
                let session = conn.client.stream_mut().take_session();
                (result, session)
            };
            if let Some(session) = session {
                keep(&session_key, session);
            }
            let lost = match res {
                Ok(answer) => return Ok(answer),
                Err(lost) => lost,
            };
            pool.borrow_mut().pop(&key);
            if retried || !lost.asks_again(reused) {
                return Err(lost.error);
            }
            retried = true;
            onetdns_core::debug!(event = "forward.conn_retry",
                transport = "doh",
                addr = %endpoint,
                path = path,
                reason = ?lost.error,
                "Could not reuse the existing connection; retrying on a new one"
            );
        }
    })
}

/// `error` as a query reports it. A failed handshake is logged too.
fn forward_error(endpoint: &Endpoint, server_name: &str, error: ConnectError) -> ForwardError {
    match error {
        ConnectError::Tcp(e) | ConnectError::Revoked(e) => e,
        ConnectError::Tls(e) => {
            crate::note_upstream_connect_failure("doh", endpoint, server_name, &e);
            ForwardError::Io(format!("DoH handshake: {e}"))
        }
        ConnectError::Preface => ForwardError::Io("DoH HTTP/2 preface".into()),
    }
}

/// Connects and starts HTTP/2, with the revocation check in force run as [`connect_tls`] runs it.
pub(crate) fn connect_h2(
    endpoint: &Endpoint,
    server_name: &str,
    deadline: Instant,
    trust: &TrustStore,
    key_exchange: KeyExchangePolicy,
    session: Option<TlsSession>,
) -> Result<DohConn, ConnectError> {
    let cfg = client_config(server_name, trust, key_exchange, session);
    let (tcp, tls, rtt_hint) = connect_tls(endpoint, &cfg, &RevocationCheck::current(), deadline)?;
    let client = H2Client::connect(TlsStream::new(tls, tcp)).map_err(|_| ConnectError::Preface)?;
    Ok(DohConn { client, rtt_hint })
}

/// Connects to the DoH server `key` names as [`connect_tls`] does, for a caller that runs HTTP/2
/// itself.
#[cfg(unix)]
pub(crate) fn connect(
    key: &TlsKey,
    trust: &TrustStore,
    revocation: &RevocationCheck,
    session: Option<TlsSession>,
    deadline: Instant,
) -> Result<crate::connect::Connected, ForwardError> {
    let (endpoint, server_name, scope) = key;
    let cfg = client_config(server_name, trust, scope.key_exchange(), session);
    connect_tls(endpoint, &cfg, revocation, deadline)
        .map_err(|failure| forward_error(endpoint, server_name, failure.into()))
}

fn client_config(
    server_name: &str,
    trust: &TrustStore,
    key_exchange: KeyExchangePolicy,
    session: Option<TlsSession>,
) -> ClientConfig {
    ClientConfig {
        server_name: server_name.to_string(),
        verify_name: true,
        roots: Some(trust.clone()),
        alpn: vec![b"h2".to_vec()],
        session,
        key_exchange,
        ..Default::default()
    }
}

/// When a probed request on a connection whose round trip is about `rtt` gives up unless the
/// server has sent something since: a live server acknowledges the PING sent with it at once.
pub(crate) fn probe_deadline(rtt: Duration, deadline: Instant) -> Instant {
    let rtt_ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
    let silence = Duration::from_millis(crate::quicdrive::silence_limit_ms(rtt_ms));
    Instant::now()
        .checked_add(silence)
        .map_or(deadline, |at| at.min(deadline))
}

/// Sets the short deadline a probed request starts with; its `on_alive` moves it out to `deadline`.
pub(crate) fn arm_probe(conn: &mut DohConn, deadline: Instant) {
    let probe_deadline = probe_deadline(conn.rtt_hint, deadline);
    conn.client
        .stream_mut()
        .inner_mut()
        .set_deadline(probe_deadline);
}

/// An outer Err means the connection is unusable. An inner Err means this query alone failed and
/// the connection is still good.
fn roundtrip(
    conn: &mut DohConn,
    server_name: &str,
    path: &str,
    wire: &[u8],
    request: &Message,
    deadline: Instant,
) -> Result<Result<Message, ForwardError>, Lost> {
    if wire.len() > 0xffff {
        return Err(ForwardError::BadResponse.into());
    }

    arm_probe(conn, deadline);
    let answer = conn.client.query_probed(server_name, path, wire, |stream| {
        stream.inner_mut().set_deadline(deadline);
    });
    let (body, age) = match answer {
        Ok(answer) => answer,
        Err(error) => {
            return Ok(Err(match status_or_lost("DoH server", error)? {
                Ok(status) => ForwardError::Io(format!("DoH non-200 status: {status}")),
                Err(error) => error,
            }));
        }
    };
    let mut resp = Message::parse(&body).map_err(|_| ForwardError::BadResponse)?;

    validate_response(request, &resp, Some(0))?;
    age_answer(&mut resp, age);
    Ok(Ok(resp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::thread;

    use std::sync::atomic::{AtomicBool, Ordering};

    use onetdns_proto::{Name, RData, RecordType};

    use crate::forwarder::Forwarder;
    use crate::socks5::test_proxy::{self, Mode, Request};
    use crate::testing::answer_for;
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
        let proxy = test_proxy::spawn(Mode::Open, &[("dns.test", addr.ip())]);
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
        let proxy = test_proxy::spawn(Mode::Password("user", "secret"), &[]);
        let resolve = |password: &str| {
            Forwarder::with_upstreams(
                vec![Upstream::doh_via(
                    Arc::new(
                        Socks5Proxy::new(proxy.addr).with_credentials("user", password.into()),
                    ),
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
        let proxy = test_proxy::spawn(Mode::Refuse(4), &[]);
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
}
