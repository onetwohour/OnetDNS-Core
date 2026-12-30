//! DoH listener: DNS over HTTP/2 over TLS, with HTTP/1.1 for clients that do not negotiate h2.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use onetdns_control::{ControlConnection, ControlServer};
use onetdns_core::memory::Budget;
use onetdns_core::token::TokenIdentity;
use onetdns_http2::{
    DohAnswer, Errand, Need, Oblivious, ObliviousHttp, Refusal, Reply, Request, Site, Web, H1, H2,
};
use onetdns_proto::{Message, RecordType};
use onetdns_runtime::stream::{refusal, Asked, Next, Queries, Received, Session};
use onetdns_runtime::{observe, Handler, RequestCtx, Transmit, Transport};
use onetdns_tls::TlsConnection;

use super::odoh::{ObliviousConn, ObliviousDoh};
use super::ohttp::OhttpConn;
use super::tls::Protocol;
use crate::cache::wire::{record_at, skip_questions};
use crate::native::NativeServer;

/// The management server, set while `control_listen_https` equals a `listen_doh` address. The DoH
/// listener there forwards non-DNS requests to it.
#[derive(Clone)]
pub(crate) struct DashboardSlot(
    Arc<onetdns_core::SnapshotCell<Option<(SocketAddr, Arc<ControlServer>)>>>,
);

impl Default for DashboardSlot {
    fn default() -> Self {
        Self(Arc::new(onetdns_core::SnapshotCell::from_pointee(None)))
    }
}

impl DashboardSlot {
    pub(crate) fn publish(&self, shared: Option<(SocketAddr, Arc<ControlServer>)>) {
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
    web: Arc<ControlServer>,
    peer: SocketAddr,
    local: SocketAddr,
}

impl Web for Dashboard {
    fn requests(&self) -> &Arc<Budget> {
        self.web.requests()
    }

    fn refuse(&self, refusal: Refusal) -> Vec<u8> {
        match refusal {
            Refusal::TooLarge(bytes) => self.web.too_large(bytes, self.peer),
            Refusal::Overloaded => self.web.overloaded(self.peer),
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
    let [_, _, _, _, _, _, a0, a1, n0, n1, ..] = *wire else {
        return None;
    };
    let answers = u32::from(u16::from_be_bytes([a0, a1]));
    let authorities = u32::from(u16::from_be_bytes([n0, n1]));
    let mut pos = skip_questions(wire)?;
    let mut shortest = None;
    for at in 0..answers + authorities {
        let record = record_at(wire, pos)?;
        pos = record.end;
        let mut life = record.ttl;
        if at >= answers {
            if record.rtype != RecordType::SOA {
                continue;
            }
            life = life.min(u32::from_be_bytes(*record.rdata.last_chunk()?));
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
fn path_token(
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

/// The identity of a request's path token, if it has one, or the status that refuses the request.
/// What has no answer in DNS is the request's fault, so it gets a 4xx; a 5xx means a server fault,
/// and clients would resend to the same server.
pub(crate) fn admit(
    handler: &NativeServer,
    transport: &'static str,
    client: SocketAddr,
    query: &[u8],
    token: Option<&str>,
) -> Result<Option<TokenIdentity>, &'static str> {
    if let Some((stage, detail)) = refusal(query) {
        observe::record_error(transport, stage, Some(client), detail);
        return Err("400");
    }
    let Some(token) = token else {
        return Ok(None);
    };
    let identity = path_token(handler, transport, client, token);
    identity.map(Some).ok_or("403")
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

    const NAME: &'static str = onetdns_core::Transport::DoH.name();

    fn ignores(&self, source: IpAddr) -> bool {
        self.handler.drops_source(source)
    }

    fn start(self: &Arc<Self>, peer: SocketAddr, tls: &TlsConnection) -> Http {
        let version = if tls.alpn() == Some(b"h2") {
            Version::H2(Box::default())
        } else {
            Version::H1(H1::default())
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
}

pub(super) struct Http {
    client: Client,
    version: Version,
}

enum Version {
    H1(H1),
    H2(Box<H2>),
    /// An HTTP/1.1 connection whose one request is for the management server.
    Web(Box<ControlConnection>),
}

impl Http {
    /// Goes on as a connection of the management server, with the input that is for it.
    fn turn_to_web(
        &mut self,
        input: &mut [u8],
        queries: &mut Queries<'_>,
        out: &mut Vec<u8>,
    ) -> Received {
        let Some(Dashboard { web, peer, local }) = self.client.dashboard.take() else {
            let (used, next) = (input.len(), Next::End);
            return Received { used, next };
        };
        let mut web = Box::new(web.connect(peer, local.port(), true));
        let received = web.receive(input, queries, out);
        self.version = Version::Web(web);
        received
    }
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
            Version::Web(web) => return web.receive(input, queries, out),
        };
        let (used, need) = received.unwrap_or_else(|error| {
            client.record("http2_connection", format_args!("{error:?}"));
            (input.len(), Need::End)
        });
        let next = match need {
            Need::Input => Next::Input,
            Need::Room => Next::Room,
            Need::Output => Next::Output,
            Need::Web => return self.turn_to_web(input, queries, out),
            Need::End => Next::End,
        };
        Received { used, next }
    }

    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next> {
        match &mut self.version {
            Version::H1(h1) => {
                if !wire.is_empty() {
                    h1.answer(wire, http_freshness_secs, out);
                }
                None
            }
            Version::H2(h2) => {
                let goes_on = h2.answer(stream, wire, http_freshness_secs, out);
                (!goes_on).then_some(Next::End)
            }
            Version::Web(web) => web.answer(stream, wire, out),
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match &self.version {
            Version::H1(h1) => h1.deadline(),
            Version::H2(h2) => h2.deadline(),
            Version::Web(web) => web.deadline(),
        }
    }

    fn held(&self) -> usize {
        match &self.version {
            Version::H1(_) => 0,
            Version::H2(h2) => h2.held(),
            Version::Web(web) => web.held(),
        }
    }

    fn stop(&mut self, out: &mut Vec<u8>) {
        match &mut self.version {
            Version::H1(_) => {}
            Version::H2(h2) => h2.stop(out),
            Version::Web(web) => web.stop(out),
        }
    }

    fn close(&mut self, cut: Option<ErrorKind>, out: &mut Vec<u8>) {
        match &mut self.version {
            Version::H1(_) => {}
            Version::H2(h2) => h2.close(out),
            Version::Web(web) => web.close(cut, out),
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
            transport: Transport::DoH,
            raw,
            auth_identity: auth_identity(self.certificate.as_deref(), token),
        }
    }

    fn admit(
        &self,
        query: &[u8],
        token: Option<&str>,
    ) -> Result<Option<TokenIdentity>, &'static str> {
        admit(&self.doh.handler, "doh", self.peer, query, token)
    }

    fn resolve(&self, query: &[u8]) -> Result<Option<DohAnswer>, &'static str> {
        self.admit(query, None)?;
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
                self.queries.run(stream, held, move |promise| {
                    if let Some(response) = client.run(&errand) {
                        promise.keep(response);
                    }
                })
            }
            Request::Web(request) => {
                let Some(dashboard) = self.client.dashboard.clone() else {
                    return Reply::Status("404");
                };
                self.queries.run(stream, 0, move |promise| {
                    let Dashboard { web, peer, local } = dashboard;
                    promise.keep(web.answer(request, peer, local.port()));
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
        let token = match client.admit(query, token) {
            Ok(token) => token,
            Err(status) => return Reply::Status(status),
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
