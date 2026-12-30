//! DoH listener: DNS over HTTP/2 over TLS, with HTTP/1.1 for clients that do not negotiate h2.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use onetdns_core::memory::Budget;
use onetdns_core::token::TokenIdentity;
use onetdns_http2::{
    DohAnswer, Errand, Need, Oblivious, ObliviousHttp, Refusal, Reply, Request, Site, Web, H1, H2,
};
use onetdns_proto::{Message, RecordType};
use onetdns_runtime::stream::{Asked, Left, Next, Queries, Received, Session, MESSAGE_DEADLINE};
use onetdns_runtime::{observe, Handler, RequestCtx, Transmit, Transport};
use onetdns_tls::TlsConnection;

use super::odoh::{ObliviousConn, ObliviousDoh};
use super::ohttp::OhttpConn;
use super::tls::Protocol;
use crate::cache::wire::skip_name;
use crate::native::NativeServer;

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
    fn for_client(&self, peer: SocketAddr) -> Option<Dashboard> {
        let slot = self.slot.0.load();
        let (addr, web) = slot.as_ref().as_ref()?;
        (*addr == self.addr).then(|| Dashboard {
            web: web.clone(),
            peer,
            local: self.addr,
        })
    }
}

/// The management server as the web server of one connection.
#[derive(Clone)]
struct Dashboard {
    web: Arc<onetdns_control::SharedWeb>,
    peer: SocketAddr,
    local: SocketAddr,
}

impl Web for Dashboard {
    fn requests(&self) -> &Arc<Budget> {
        self.web.requests()
    }

    fn refuse(&self, refusal: Refusal) -> Vec<u8> {
        match refusal {
            Refusal::TooLarge(bytes) => self.web.too_large(bytes, self.peer, self.local),
            Refusal::Overloaded => self.web.overloaded(self.peer, self.local),
        }
    }
}

/// max-age for the response `wire`. RFC 8484 caps it at the smallest answer TTL and, for a negative
/// answer, at the SOA MINIMUM, which also holds behind an alias; 0 when there is neither. Without
/// it, intermediate caches would guess a lifetime and could keep the answer past its TTL.
pub(crate) fn http_freshness_secs(wire: &[u8]) -> u32 {
    shortest_life(wire).unwrap_or(0)
}

fn shortest_life(wire: &[u8]) -> Option<u32> {
    let [_, _, _, _, q0, q1, a0, a1, n0, n1, ..] = *wire else {
        return None;
    };
    let questions = u16::from_be_bytes([q0, q1]);
    let answers = u32::from(u16::from_be_bytes([a0, a1]));
    let authorities = u32::from(u16::from_be_bytes([n0, n1]));
    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_name(wire, pos)? + 4;
    }
    let mut shortest = None;
    for at in 0..answers + authorities {
        let (fixed, rest) = wire.get(skip_name(wire, pos)?..)?.split_first_chunk()?;
        let [t0, t1, _, _, ttl @ .., l0, l1]: [u8; 10] = *fixed;
        let rdata = rest.get(..usize::from(u16::from_be_bytes([l0, l1])))?;
        pos = wire.len() - rest.len() + rdata.len();
        let mut life = u32::from_be_bytes(ttl);
        if at >= answers {
            if u16::from_be_bytes([t0, t1]) != RecordType::SOA.0 {
                continue;
            }
            life = life.min(u32::from_be_bytes(*rdata.last_chunk()?));
        }
        shortest = Some(shortest.map_or(life, |shortest: u32| shortest.min(life)));
    }
    shortest
}

/// The response as an HTTP body; one that cannot be encoded becomes a 502.
struct Body(Option<Result<DohAnswer, &'static str>>);

impl Transmit for Body {
    fn send(&mut self, response: &Message) -> Option<&[u8]> {
        let encoded = response.try_encode().map_err(|_| "502");
        let answer = encoded.map(|body| DohAnswer {
            max_age: http_freshness_secs(&body),
            body,
        });
        Some(&self.0.insert(answer).as_ref().ok()?.body)
    }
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

/// What a DoH listener serves: DNS, the `oblivious` services, and the management server while
/// `dashboard` holds one.
pub(super) struct Doh {
    pub handler: Arc<NativeServer>,
    pub path: String,
    pub oblivious: Option<Arc<ObliviousDoh>>,
    pub dashboard: Option<DashboardAt>,
}

impl Protocol for Doh {
    type Session = Http;

    const TRANSPORT: Transport = Transport::DoH;

    fn start(self: &Arc<Self>, peer: SocketAddr, tls: &TlsConnection) -> Http {
        let version = if tls.alpn() == Some(b"h2") {
            Version::H2(Box::new(H2::new(MESSAGE_DEADLINE)))
        } else {
            Version::H1(H1::new(MESSAGE_DEADLINE))
        };
        let dashboard = self.dashboard.as_ref();
        let client = Client {
            doh: self.clone(),
            peer,
            certificate: tls.client_auth_identity().map(Box::from),
            dashboard: dashboard.and_then(|dashboard| dashboard.for_client(peer)),
        };
        Http { client, version }
    }

    fn leave(session: Http, tls: TlsConnection, data: Vec<u8>, left: Left) {
        let Client {
            peer, dashboard, ..
        } = session.client;
        if let Some(dashboard) = dashboard {
            dashboard.web.take_over(onetdns_control::HandedOver {
                peer,
                socket: left.stream,
                tls,
                ciphertext: left.unread,
                plaintext: data,
                drain: left.place.stopping.clone(),
                stop: left.place.cut.clone(),
                place: left.place,
            });
        }
    }
}

pub(super) struct Http {
    client: Client,
    version: Version,
}

enum Version {
    H1(H1),
    H2(Box<H2>),
}

impl Session for Http {
    fn receive(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let now = queries.now();
        let client = &self.client;
        let mut visit = Visit { client, queries };
        let received = match &mut self.version {
            Version::H1(h1) => {
                let need = h1.receive(input, &mut visit, now, out);
                let used = if need == Need::End { input.len() } else { 0 };
                Ok((used, need))
            }
            Version::H2(h2) => h2.receive(input, &mut visit, now, out),
        };
        let (used, need) = received.unwrap_or_else(|error| {
            client.record("http2_connection", format_args!("{error:?}"));
            (input.len(), Need::End)
        });
        let next = match need {
            Need::Input => Next::Input,
            Need::Room => Next::Room,
            Need::Output => Next::Output,
            Need::Leave => Next::Leave,
            Need::End => Next::End,
        };
        Received { used, next }
    }

    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> bool {
        match &mut self.version {
            Version::H1(_) if wire.is_empty() => false,
            Version::H1(h1) => {
                h1.answer(wire, http_freshness_secs, out);
                true
            }
            Version::H2(h2) => h2.answer(stream, wire, http_freshness_secs, out),
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match &self.version {
            Version::H1(h1) => h1.deadline(),
            Version::H2(h2) => h2.deadline(),
        }
    }

    fn held(&self) -> usize {
        match &self.version {
            Version::H1(_) => 0,
            Version::H2(h2) => h2.held(),
        }
    }

    fn stop(&mut self, out: &mut Vec<u8>) {
        if let Version::H2(h2) = &mut self.version {
            h2.stop(out);
        }
    }

    fn close(&mut self, _: Option<ErrorKind>, out: &mut Vec<u8>) {
        if let Version::H2(h2) = &mut self.version {
            h2.close(out);
        }
    }
}

#[derive(Clone)]
struct Client {
    doh: Arc<Doh>,
    peer: SocketAddr,
    certificate: Option<Box<str>>,
    dashboard: Option<Dashboard>,
}

impl Client {
    fn record(&self, stage: &'static str, detail: impl std::fmt::Display) {
        observe::record_error("doh", stage, Some(self.peer), detail);
    }

    fn ctx<'a>(
        &'a self,
        raw: Option<&'a [u8]>,
        token: Option<&'a TokenIdentity>,
    ) -> RequestCtx<'a> {
        RequestCtx {
            src: self.peer,
            transport: Doh::TRANSPORT,
            raw,
            auth_identity: auth_identity(self.certificate.as_deref(), token),
        }
    }

    /// Refuses what has no answer in DNS. It is the request's fault, so it gets a 4xx; a 5xx means
    /// a server fault, and clients would resend to the same server.
    fn check(&self, query: &[u8]) -> Result<(), &'static str> {
        if query.len() < 12 {
            self.record("dns_short_message", "DNS message shorter than its header");
            return Err("400");
        }
        if query[2] & 0x80 != 0 {
            self.record("dns_response_as_query", "unsolicited DNS response");
            return Err("400");
        }
        Ok(())
    }

    fn resolve(&self, query: &[u8]) -> Result<Option<DohAnswer>, &'static str> {
        self.check(query)?;
        let request = Message::parse(query).map_err(|error| {
            self.record("dns_parse", error);
            "400"
        })?;
        let mut body = Body(None);
        let ctx = self.ctx(Some(query), None);
        self.doh
            .handler
            .respond(&request, &ctx, Instant::now(), &mut body);
        body.0.transpose()
    }

    /// The HTTP/1.1 response to `errand`, which may wait for a target or a gateway.
    fn run(&self, errand: &Errand) -> Option<Vec<u8>> {
        let service = self.doh.oblivious.as_deref()?;
        let resolve = |query: &[u8]| self.resolve(query);
        let admit_relay = || self.doh.handler.admit_relay(&self.ctx(None, None));
        let ohttp = OhttpConn {
            gateway: service.gateway.as_ref(),
            relays: service.ohttp_relays.as_ref(),
            peer: self.peer,
            doh_path: &self.doh.path,
            resolve,
            admit_relay,
        };
        let odoh = ObliviousConn {
            service,
            peer: self.peer,
            resolve,
            admit_relay,
        };
        let serves_ohttp = service.gateway.is_some() || service.ohttp_relays.is_some();
        let serves_odoh = service.target.is_some() || service.proxy.is_some();
        errand.run(
            &self.doh.path,
            serves_odoh.then_some(&odoh as &dyn Oblivious),
            serves_ohttp.then_some(&ohttp as &dyn ObliviousHttp),
        )
    }
}

/// A connection's client while its input is read.
struct Visit<'a, 'q> {
    client: &'a Client,
    queries: &'a mut Queries<'q>,
}

impl Site for Visit<'_, '_> {
    fn doh_path(&self) -> &str {
        &self.client.doh.path
    }

    fn web(&self) -> Option<&dyn Web> {
        let dashboard = self.client.dashboard.as_ref();
        dashboard.map(|dashboard| dashboard as &dyn Web)
    }

    fn oblivious(&self) -> bool {
        self.client.doh.oblivious.is_some()
    }

    fn relays(&self, path: &[u8]) -> bool {
        let service = self.client.doh.oblivious.as_ref();
        service
            .and_then(|service| service.ohttp_relays.as_ref()?.gateway(path))
            .is_some()
    }

    fn ask(&mut self, stream: u32, request: Request<'_>) -> Reply<'_> {
        let taken = match request {
            Request::Dns { query, token } => return self.resolve(stream, query, token),
            Request::Errand(errand) => {
                let client = self.client.clone();
                let held = errand.held();
                self.queries.run(stream, held, move || client.run(&errand))
            }
            Request::Web(request) => {
                let Some(dashboard) = self.client.dashboard.clone() else {
                    return Reply::Status("404");
                };
                self.queries.run(stream, 0, move || {
                    let Dashboard { web, peer, local } = dashboard;
                    Some(web.answer(request, peer, local))
                })
            }
        };
        if taken {
            Reply::LaterHttp
        } else {
            Reply::Status("503")
        }
    }
}

impl Visit<'_, '_> {
    fn resolve(&mut self, stream: u32, query: &[u8], token: Option<&str>) -> Reply<'_> {
        let client = self.client;
        if let Err(status) = client.check(query) {
            return Reply::Status(status);
        }
        let named = token.map(|token| path_token(&client.doh.handler, "doh", client.peer, token));
        let Ok(token) = named.map_or(Ok(None), |named| named.map(Some).ok_or(())) else {
            return Reply::Status("403");
        };
        let ctx = client.ctx(Some(query), token.as_ref());
        match self.queries.ask(stream, query, &ctx) {
            Asked::Answer(wire) => Reply::Dns {
                wire,
                max_age: http_freshness_secs(wire),
            },
            Asked::Later => Reply::LaterDns,
            Asked::Full => Reply::Full,
            Asked::Silent => Reply::Silent,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doh.rs"]
mod tests;
