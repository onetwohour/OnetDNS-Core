//! DoH listener: DNS over HTTP/2 over TLS, with HTTP/1.1 for clients that do not negotiate h2.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::memory::{Budget, Buffer};
use onetdns_core::tcp::DeadlineTcp;
use onetdns_core::token::TokenIdentity;
use onetdns_proto::Message;
use onetdns_runtime::{Handler, RequestCtx, Transmit, Transport as RtTransport};
use onetdns_tls::{server_handshake, ServerConfig, TlsStream};

use super::connection_limit::{
    spawn_bounded_connection_thread, AdmissionProtocol, AdmittedConnection, ConnectionLimiter,
    ConnectionSignals, EncryptedTcpListener, PrefixedTcp,
};
use super::observe;
use super::odoh::{ObliviousConn, ObliviousDoh};
use super::ohttp::OhttpConn;
use crate::native::NativeServer;

const DOH_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// The management server, set while `control_listen_https` equals a `listen_doh` address. The DoH
/// listener there forwards non-DNS requests to it.
#[derive(Clone)]
pub(crate) struct DashboardSlot(
    Arc<onetdns_core::SnapshotCell<Option<(SocketAddr, Arc<onetdns_control::SharedWeb>)>>>,
);

impl Default for DashboardSlot {
    fn default() -> Self {
        Self(Arc::new(onetdns_core::SnapshotCell::from_pointee(None)))
    }
}

impl DashboardSlot {
    pub(crate) fn publish(&self, shared: Option<(SocketAddr, Arc<onetdns_control::SharedWeb>)>) {
        self.0.store(Arc::new(shared));
    }

    /// The slot as seen by the DoH listener on `addr`.
    pub(crate) fn at(&self, addr: SocketAddr) -> DashboardAt {
        DashboardAt {
            slot: self.clone(),
            addr,
        }
    }
}

#[derive(Clone)]
pub(crate) struct DashboardAt {
    slot: DashboardSlot,
    addr: SocketAddr,
}

impl DashboardAt {
    /// Read per connection, so new connections stop reaching it once the dashboard moves.
    fn current(&self) -> Option<Arc<onetdns_control::SharedWeb>> {
        self.slot
            .0
            .load()
            .as_ref()
            .as_ref()
            .filter(|(addr, _)| *addr == self.addr)
            .map(|(_, web)| web.clone())
    }
}

/// The management server as the web server of one HTTP/2 connection.
struct DashboardConn<'a> {
    web: &'a onetdns_control::SharedWeb,
    peer: SocketAddr,
    local: SocketAddr,
}

impl onetdns_http2::Web for DashboardConn<'_> {
    fn requests(&self) -> &Arc<Budget> {
        self.web.requests()
    }

    fn answer(&self, request: Buffer) -> Vec<u8> {
        self.web.answer(request, self.peer, self.local)
    }

    fn refuse(&self, refusal: onetdns_http2::Refusal) -> Vec<u8> {
        match refusal {
            onetdns_http2::Refusal::TooLarge(bytes) => {
                self.web.too_large(bytes, self.peer, self.local)
            }
            onetdns_http2::Refusal::Overloaded => self.web.overloaded(self.peer, self.local),
        }
    }
}

/// max-age for the response. RFC 8484 caps it at the smallest answer TTL and, for a negative
/// answer, at the SOA MINIMUM, which also holds behind an alias; 0 when there is neither. Without
/// it, intermediate caches would guess a lifetime and could keep the answer past its TTL.
pub(crate) fn http_freshness_secs(msg: &Message) -> u32 {
    let negative = msg
        .authorities
        .iter()
        .filter_map(|record| match &record.rdata {
            onetdns_proto::RData::Soa(soa) => Some(record.ttl.min(soa.minimum)),
            _ => None,
        });
    msg.answers
        .iter()
        .map(|record| record.ttl)
        .chain(negative)
        .min()
        .unwrap_or(0)
}

fn doh_answer(response: &Message) -> Result<onetdns_http2::DohAnswer, &'static str> {
    Ok(onetdns_http2::DohAnswer {
        body: response.try_encode().map_err(|_| "502")?,
        max_age: http_freshness_secs(response),
    })
}

/// The response as an HTTP body; one that cannot be encoded becomes a 502.
struct Body(Option<Result<onetdns_http2::DohAnswer, &'static str>>);

impl Transmit for Body {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        let answer = self.0.insert(doh_answer(response)).as_ref().ok()?;
        Some(&answer.body)
    }
}

/// Serves DoH on the bound `listener`, the `oblivious` services, and the management server while
/// `dashboard` holds one.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_doh(
    listener: TcpListener,
    tls: Arc<onetdns_core::SnapshotCell<ServerConfig>>,
    handler: Arc<NativeServer>,
    path: String,
    oblivious: Option<Arc<ObliviousDoh>>,
    admission: Arc<ConnectionLimiter>,
    shutdown: Arc<AtomicBool>,
    dashboard: Option<DashboardAt>,
) -> io::Result<EncryptedTcpListener> {
    let path = Arc::new(path);
    let drops = handler.clone();
    EncryptedTcpListener::spawn(
        listener,
        "doh",
        AdmissionProtocol::Tls,
        admission,
        move |source| drops.drops_source(source),
        Some(shutdown),
        move |connection: AdmittedConnection| {
            let peer = connection.peer;
            let tls = tls.clone();
            let handler = handler.clone();
            let path = path.clone();
            let oblivious = oblivious.clone();
            let dashboard = dashboard.clone();
            let spawned = spawn_bounded_connection_thread("doh-connection", move || {
                let AdmittedConnection {
                    stream,
                    signals,
                    hold: _hold,
                    ..
                } = connection;
                let result = onetdns_core::isolation::catch_request(|| {
                    serve_conn(
                        stream,
                        tls.load().as_arc().clone(),
                        &handler,
                        &path,
                        oblivious.as_deref(),
                        dashboard.as_ref(),
                        &signals,
                    )
                });
                if let Ok(Err(stage)) = result {
                    if !signals.stopping() {
                        observe::record_error("doh", stage, Some(peer), stage);
                    }
                }
            });
            match spawned {
                Ok(thread) => drop(thread),
                Err(error) => observe::record_error("doh", "thread_spawn", Some(peer), error),
            }
        },
    )
}

/// The identity of a client's path token, if a client entry lists it: anyone can make one up. A
/// refused token is logged by its identity, never by the token.
pub(crate) fn path_token(
    handler: &NativeServer,
    transport: &'static str,
    peer: SocketAddr,
    token: &str,
) -> Option<TokenIdentity> {
    let Some(identity) = TokenIdentity::of(token) else {
        observe::record_error(
            transport,
            "path_token_malformed",
            Some(peer),
            "not 32 hex digits",
        );
        return None;
    };
    if handler.filter.load().lists_client_id(identity.as_str()) {
        return Some(identity);
    }
    observe::record_error(
        transport,
        "path_token_unknown",
        Some(peer),
        identity.as_str(),
    );
    None
}

/// What names the client: its certificate, which proves a private key, over a bearer token.
pub(crate) fn auth_identity<'a>(
    certificate: Option<&'a str>,
    token: Option<&'a TokenIdentity>,
) -> Option<&'a str> {
    certificate.or(token.map(TokenIdentity::as_str))
}

#[expect(clippy::too_many_lines)]
fn serve_conn(
    tcp: PrefixedTcp,
    tls: Arc<ServerConfig>,
    handler: &NativeServer,
    path: &str,
    oblivious: Option<&ObliviousDoh>,
    dashboard: Option<&DashboardAt>,
    signals: &ConnectionSignals,
) -> Result<(), &'static str> {
    let src = tcp.peer_addr().map_err(|_| "peer_addr")?;
    let local = tcp.local_addr().map_err(|_| "local_addr")?;
    let mut tcp = signals.watch(DeadlineTcp::new(tcp, Instant::now() + DOH_IO_TIMEOUT));
    let conn = server_handshake(&mut tcp, tls).map_err(|_| "tls_handshake")?;

    let alpn = conn.alpn().map(|a| a.to_vec());
    let tls_auth_identity = conn.client_auth_identity().map(|s| s.to_string());
    let mut stream = TlsStream::new(conn, tcp);

    // Failures are HTTP statuses. An unreadable body is the request's fault, so it gets a 4xx; a
    // 5xx means a server fault, and clients would resend to the same server. A query the handler
    // chose not to answer gets no status; the connection just ends.
    let answer = |q: &[u8],
                  auth_identity: Option<&str>|
     -> Result<Option<onetdns_http2::DohAnswer>, &'static str> {
        let request = match Message::parse(q) {
            Ok(request) => request,
            Err(error) => {
                observe::record_error("doh", "dns_parse", Some(src), error);
                return Err("400");
            }
        };
        if request.header.response {
            observe::record_error(
                "doh",
                "dns_response_as_query",
                Some(src),
                "unsolicited DNS response",
            );
            return Err("400");
        }
        let ctx = RequestCtx {
            src,
            transport: RtTransport::DoH,
            raw: Some(q),
            auth_identity,
        };
        let mut body = Body(None);
        handler.respond(&request, &ctx, Instant::now(), &mut body);
        body.0.transpose()
    };
    let resolve = |q: &[u8]| answer(q, tls_auth_identity.as_deref());
    let dns =
        |q: &[u8], token: Option<&str>| -> Result<Option<onetdns_http2::DohAnswer>, &'static str> {
            let token = token
                .map(|token| path_token(handler, "doh", src, token).ok_or("403"))
                .transpose()?;
            answer(
                q,
                auth_identity(tls_auth_identity.as_deref(), token.as_ref()),
            )
        };
    let admit_relay = || {
        handler.admit_relay(&RequestCtx {
            src,
            transport: RtTransport::DoH,
            raw: None,
            auth_identity: tls_auth_identity.as_deref(),
        })
    };
    let ohttp = oblivious
        .filter(|service| service.gateway.is_some() || service.ohttp_relays.is_some())
        .map(|service| OhttpConn {
            gateway: service.gateway.as_ref(),
            relays: service.ohttp_relays.as_ref(),
            peer: src,
            doh_path: path,
            resolve,
            admit_relay,
        });
    let ohttp = ohttp
        .as_ref()
        .map(|conn| conn as &dyn onetdns_http2::ObliviousHttp);
    let oblivious = oblivious
        .filter(|service| service.target.is_some() || service.proxy.is_some())
        .map(|service| ObliviousConn {
            service,
            peer: src,
            resolve,
            admit_relay,
        });
    let oblivious = oblivious
        .as_ref()
        .map(|conn| conn as &dyn onetdns_http2::Oblivious);

    let reset = |stream: &mut TlsStream<DeadlineTcp<PrefixedTcp>>| {
        stream
            .inner_mut()
            .set_deadline(Instant::now() + DOH_IO_TIMEOUT)
    };
    let web = dashboard.and_then(DashboardAt::current);
    let served = match (alpn.as_deref(), web) {
        (Some(b"h2"), None) => onetdns_http2::serve_doh_with_deadline_reset(
            &mut stream,
            path,
            dns,
            reset,
            &signals.drain,
            oblivious,
            ohttp,
        )
        .map_err(|_| "http2_connection"),
        (Some(b"h2"), Some(web)) => onetdns_http2::serve_shared_with_deadline_reset(
            &mut stream,
            path,
            dns,
            reset,
            &signals.drain,
            oblivious,
            ohttp,
            &DashboardConn {
                web: &web,
                peer: src,
                local,
            },
        )
        .map_err(|_| "http2_connection"),
        (_, None) => onetdns_http2::serve_doh_h1_with_deadline_reset(
            &mut stream,
            path,
            dns,
            reset,
            oblivious,
            ohttp,
        )
        .map_err(|_| "http1_connection"),
        (_, Some(web)) => match onetdns_http2::serve_shared_h1_with_deadline_reset(
            &mut stream,
            path,
            dns,
            reset,
            oblivious,
            ohttp,
            web.requests(),
        ) {
            Ok(Some(request)) => {
                // The web server takes the connection, and closes it as it closes its own.
                let (conn, tcp, unread) = stream.into_parts();
                let (socket, ciphertext) = tcp.into_inner().into_parts();
                web.serve_connection(
                    socket,
                    conn,
                    &ciphertext,
                    request,
                    &unread,
                    onetdns_control::HandoffSignals {
                        drain: signals.drain.clone(),
                        stop: signals.stop_flags(),
                    },
                );
                return Ok(());
            }
            Ok(None) => Ok(()),
            Err(_) => Err("http1_connection"),
        },
    };
    let (mut conn, tcp, _) = stream.into_parts();
    super::dot::send_close_notify_without_waiting(&mut conn, &mut tcp.into_inner());
    served
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doh.rs"]
mod tests;
