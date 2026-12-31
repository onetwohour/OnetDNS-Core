use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use onetdns_control::{ControlConnection, ControlServer};
use onetdns_core::memory::Budget;
use onetdns_core::token::TokenIdentity;
use onetdns_http2::{
    AppResponse, Need, Oblivious, ObliviousMedia, Refusal, Reply, Request, Site, Web, H1, H2,
};
use onetdns_proto::walk::{record_at, skip_questions};
use onetdns_proto::RecordType;
use onetdns_runtime::stream::{refusal, Asked, Next, Promise, Queries, Received, Session};
use onetdns_runtime::{observe, RequestCtx, Transport};
use onetdns_tls::TlsConnection;

use super::oblivious::relay::Destination;
use super::oblivious::{
    denied, refused_unless_query, AnswerKey, ObliviousDoh, Opened, Route, Sealed,
};
use super::tls::Protocol;
use crate::native::{NativeServer, RelayAdmission};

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
    /// Read per connection, so none reaches a dashboard that has moved.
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

/// RFC 8484. Without it, caches would guess a lifetime past the TTL.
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

/// Anyone can make a token up, and a refused one is logged by its identity.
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

/// A 4xx for what has no answer in DNS; on a 5xx clients would send it again.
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

/// The certificate proves a private key, so it goes before a bearer token.
pub(crate) fn auth_identity<'a>(
    certificate: Option<&'a str>,
    token: Option<&'a TokenIdentity>,
) -> Option<&'a str> {
    certificate.or(token.map(TokenIdentity::as_str))
}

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
        Http {
            client,
            version,
            waiting: None,
        }
    }
}

pub(super) struct Http {
    client: Client,
    version: Version,
    waiting: Option<Box<(u32, Opened)>>,
}

enum Version {
    H1(H1<Envelope>),
    H2(Box<H2<Envelope>>),
    Web(Box<ControlConnection>),
}

enum Envelope {
    Dns,
    Http,
    Sealed(Box<AnswerKey>),
}

impl Envelope {
    fn seal(self, wire: &[u8], peer: SocketAddr) -> AppResponse<'_> {
        match self {
            _ if wire.is_empty() => AppResponse::Reset,
            Envelope::Dns => dns_answer(wire),
            Envelope::Http => AppResponse::of_http1(wire),
            Envelope::Sealed(key) => key.seal(Ok(wire), peer),
        }
    }
}

fn dns_answer(wire: &[u8]) -> AppResponse<'_> {
    AppResponse::Dns {
        wire,
        max_age: http_freshness_secs(wire),
    }
}

impl Http {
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
        let mut visit = Visit {
            client: &self.client,
            queries,
            waiting: &mut self.waiting,
            shakes: false,
        };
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
            visit
                .client
                .record("http2_connection", format_args!("{error:?}"));
            (input.len(), Need::End)
        });
        let next = match need {
            Need::Input => Next::Input,
            Need::Room if visit.shakes => Next::Handshake,
            Need::Room => Next::Room,
            Need::Output => Next::Output,
            Need::Web => return self.turn_to_web(input, queries, out),
            Need::End => Next::End,
        };
        Received { used, next }
    }

    fn answer(&mut self, stream: u32, wire: &[u8], out: &mut Vec<u8>) -> Option<Next> {
        let peer = self.client.peer;
        let seal = |envelope: Envelope| envelope.seal(wire, peer);
        match &mut self.version {
            Version::H1(h1) => {
                h1.answer(seal, out);
                None
            }
            Version::H2(h2) => (!h2.answer(stream, seal, out)).then_some(Next::End),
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
        let waiting = self.waiting.as_deref();
        let waiting = waiting.map_or(0, |waiting| {
            size_of_val(waiting) + waiting.1.query.capacity()
        });
        waiting
            + match &self.version {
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
}

struct Visit<'a, 'q> {
    client: &'a Client,
    queries: &'a mut Queries<'q>,
    waiting: &'a mut Option<Box<(u32, Opened)>>,
    shakes: bool,
}

impl Site for Visit<'_, '_> {
    type Envelope = Envelope;

    fn doh_path(&self) -> &str {
        &self.client.doh.path
    }

    fn web(&self) -> Option<&dyn Web> {
        let dashboard = self.client.dashboard.as_ref();
        dashboard.map(|dashboard| dashboard as &dyn Web)
    }

    fn relays(&self, path: &[u8]) -> bool {
        let service = self.client.doh.oblivious.as_ref();
        service.is_some_and(|service| service.relays_to(path).is_some())
    }

    fn ask(&mut self, stream: u32, request: Request<'_>) -> Reply<'_, Envelope> {
        match request {
            Request::Dns { query, token } => self.resolve(stream, query, token),
            Request::Oblivious(request) => self.route(stream, request),
            Request::Web(request) => {
                let Some(dashboard) = self.client.dashboard.clone() else {
                    return status("404");
                };
                self.leave(stream, 0, move || {
                    let Dashboard { web, peer, local } = dashboard;
                    web.answer(request, peer, local.port())
                })
            }
        }
    }
}

fn status<'a>(status: &'static str) -> Reply<'a, Envelope> {
    Reply::Now(AppResponse::Status(status))
}

impl Visit<'_, '_> {
    fn leave(
        &mut self,
        stream: u32,
        held: usize,
        job: impl FnOnce() -> Vec<u8> + Send + 'static,
    ) -> Reply<'_, Envelope> {
        let job = move |promise: Promise| promise.keep(job());
        if self.queries.run(stream, held, job) {
            Reply::Later(Envelope::Http)
        } else {
            status("503")
        }
    }

    fn resolve(&mut self, stream: u32, query: &[u8], token: Option<&str>) -> Reply<'_, Envelope> {
        let client = self.client;
        let token = match client.admit(query, token) {
            Ok(token) => token,
            Err(refused) => return status(refused),
        };
        let ctx = client.ctx(Some(query), token.as_ref());
        match self.queries.ask(stream, query, &ctx) {
            Asked::Answer(wire) => Reply::Now(dns_answer(wire)),
            Asked::Later => Reply::Later(Envelope::Dns),
            Asked::Full => Reply::Full,
            Asked::Silent => Reply::Silent,
        }
    }

    fn route(&mut self, stream: u32, request: Oblivious<'_>) -> Reply<'_, Envelope> {
        let Some(service) = &self.client.doh.oblivious else {
            return status(match request {
                Oblivious::OdohConfigs | Oblivious::OhttpKeys => "404",
                _ => "415",
            });
        };
        match service.route(request) {
            Route::Here(response) => Reply::Now(response),
            Route::Open(sealed) => self.open(stream, sealed),
            Route::Relay(to, media, message) => self.relay(stream, service, (to, media), message),
        }
    }

    fn open(&mut self, stream: u32, sealed: Sealed<'_>) -> Reply<'_, Envelope> {
        let (peer, path) = (self.client.peer, &self.client.doh.path);
        let opened = match self.waiting.take().map(|waiting| *waiting) {
            Some((of, opened)) if of == stream => opened,
            _ if !self.queries.take_handshake() => {
                self.shakes = true;
                return Reply::Full;
            }
            _ => match sealed.open(path, peer) {
                Ok(opened) => opened,
                Err(refused) => return Reply::Now(refused),
            },
        };
        let Opened { query, answer } = opened;
        let refused = self.client.admit(&query, None).err().map(Err);
        if let Some(refused) = refused.or_else(|| refused_unless_query(&query)) {
            let refused = refused.as_deref().map_err(|status| *status);
            return Reply::Now(answer.seal(refused, peer));
        }
        let ctx = self.client.ctx(Some(&query), None);
        match self.queries.ask(stream, &query, &ctx) {
            Asked::Answer(wire) => Reply::Now(answer.seal(Ok(wire), peer)),
            Asked::Later => Reply::Later(Envelope::Sealed(Box::new(answer))),
            Asked::Full => {
                *self.waiting = Some(Box::new((stream, Opened { query, answer })));
                Reply::Full
            }
            // The proxy's connection carries other clients' queries.
            Asked::Silent => Reply::Now(AppResponse::Reset),
        }
    }

    fn relay(
        &mut self,
        stream: u32,
        service: &ObliviousDoh,
        (to, media): (&Arc<Destination>, ObliviousMedia),
        message: &[u8],
    ) -> Reply<'_, Envelope> {
        let client = self.client;
        match client.doh.handler.admit_relay(&client.ctx(None, None)) {
            RelayAdmission::Allow => {}
            RelayAdmission::Drop => return Reply::Now(AppResponse::Reset),
            RelayAdmission::Deny => return Reply::Now(denied()),
            RelayAdmission::Throttle => return status("429"),
        }
        let (forwarder, to) = (service.forwarder.clone(), to.clone());
        let message = message.to_vec();
        self.leave(stream, message.len(), move || {
            AppResponse::Http(forwarder.send(&to, media, &message)).into_http1()
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/transport/doh.rs"]
mod tests;
