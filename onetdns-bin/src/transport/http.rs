use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_control::ControlServer;
use onetdns_core::memory::Budget;
use onetdns_core::token::TokenIdentity;
use onetdns_http2::{AppResponse, Oblivious, ObliviousMedia, Refusal, Reply, Request, Site, Web};
use onetdns_proto::walk::{record_at, skip_questions};
use onetdns_proto::RecordType;
use onetdns_runtime::stream::{refusal, Asked, Promise, Queries};
use onetdns_runtime::{observe, RequestCtx, Transport};

use super::oblivious::relay::Destination;
use super::oblivious::{
    denied, refused_unless_query, AnswerKey, ObliviousDoh, Opened, Route, Sealed,
};
use crate::native::{NativeServer, RelayAdmission};

/// RFC 8484. Without it, caches would guess a lifetime past the TTL.
pub(super) fn http_freshness_secs(wire: &[u8]) -> u32 {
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
        let (record, end) = record_at(wire, pos)?;
        pos = end;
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

fn dns_answer(wire: &[u8]) -> AppResponse<'_> {
    AppResponse::Dns {
        wire,
        max_age: http_freshness_secs(wire),
    }
}

#[derive(Clone)]
pub(super) struct HttpService {
    pub handler: Arc<NativeServer>,
    pub path: String,
    pub oblivious: Option<Arc<ObliviousDoh>>,
}

#[derive(Clone)]
pub(super) struct Dashboard {
    pub web: Arc<ControlServer>,
    pub peer: SocketAddr,
    pub local: SocketAddr,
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

pub(super) enum Envelope {
    Dns,
    Http,
    Sealed(Box<AnswerKey>),
}

impl Envelope {
    pub(super) fn seal(self, wire: &[u8], peer: SocketAddr) -> AppResponse<'_> {
        match self {
            _ if wire.is_empty() => AppResponse::Reset,
            Envelope::Dns => dns_answer(wire),
            Envelope::Http => AppResponse::of_http1(wire),
            Envelope::Sealed(key) => key.seal(Ok(wire), peer),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Client<'a> {
    pub service: &'a HttpService,
    pub transport: Transport,
    pub peer: SocketAddr,
    pub certificate: Option<&'a str>,
    pub dashboard: Option<&'a Dashboard>,
}

impl<'a> Client<'a> {
    pub(super) fn record(&self, stage: &'static str, detail: impl std::fmt::Display) {
        observe::record_error(self.transport.name(), stage, Some(self.peer), detail);
    }

    /// The certificate proves a private key, so it goes before a bearer token.
    fn ctx(&self, raw: Option<&'a [u8]>, token: Option<&'a TokenIdentity>) -> RequestCtx<'a> {
        RequestCtx {
            src: self.peer,
            transport: self.transport,
            raw,
            auth_identity: self.certificate.or(token.map(TokenIdentity::as_str)),
        }
    }

    /// A 4xx for what has no answer in DNS; on a 5xx clients would send it again.
    fn admit(
        &self,
        query: &[u8],
        token: Option<&str>,
    ) -> Result<Option<TokenIdentity>, &'static str> {
        if let Some((stage, detail)) = refusal(query) {
            self.record(stage, detail);
            return Err("400");
        }
        token.map(|token| self.identify(token)).transpose()
    }

    /// Anyone can make a token up, and a refused one is logged by its identity.
    fn identify(&self, token: &str) -> Result<TokenIdentity, &'static str> {
        let Some(identity) = TokenIdentity::of(token) else {
            self.record("path_token_malformed", "not 32 hex digits");
            return Err("403");
        };
        let filter = self.service.handler.filter.load();
        if !filter.lists_client_id(identity.as_str()) {
            self.record("path_token_unknown", identity.as_str());
            return Err("403");
        }
        Ok(identity)
    }
}

#[derive(Default)]
pub(super) struct Kept(Option<Box<(u32, Opened)>>);

impl Kept {
    fn take(&mut self, stream: u32) -> Option<Opened> {
        let (of, opened) = *self.0.take()?;
        (of == stream).then_some(opened)
    }

    pub(super) fn keep(&mut self, stream: u32, opened: Opened) {
        self.0 = Some(Box::new((stream, opened)));
    }

    pub(super) fn held(&self) -> usize {
        self.0.as_deref().map_or(0, |kept| {
            let (_, opened) = kept;
            size_of_val(kept) + opened.query.capacity()
        })
    }
}

pub(super) struct Visit<'a, 'q> {
    pub client: Client<'a>,
    pub queries: &'a mut Queries<'q>,
    pub kept: &'a mut Kept,
    pub shakes: bool,
}

impl Site for Visit<'_, '_> {
    type Envelope = Envelope;

    fn doh_path(&self) -> &str {
        &self.client.service.path
    }

    fn web(&self) -> Option<&dyn Web> {
        self.client.dashboard.map(|dashboard| dashboard as &dyn Web)
    }

    fn relays(&self, path: &[u8]) -> bool {
        let service = self.client.service.oblivious.as_ref();
        service.is_some_and(|service| service.relays_to(path).is_some())
    }

    fn ask(&mut self, stream: u32, request: Request<'_>) -> Reply<'_, Envelope> {
        match request {
            Request::Dns { query, token } => self.resolve(stream, query, token),
            Request::Oblivious(request) => self.route(stream, request),
            Request::Web(request) => {
                let Some(dashboard) = self.client.dashboard.cloned() else {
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
        let Some(service) = &self.client.service.oblivious else {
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
        let client = self.client;
        let opened = match self.kept.take(stream) {
            Some(opened) => opened,
            None if !self.queries.take_handshake() => {
                self.shakes = true;
                return Reply::Full;
            }
            None => match sealed.open(&client.service.path, client.peer) {
                Ok(opened) => opened,
                Err(refused) => return Reply::Now(refused),
            },
        };
        let Opened { query, answer } = opened;
        let refused = client.admit(&query, None).err().map(Err);
        if let Some(refused) = refused.or_else(|| refused_unless_query(&query)) {
            let refused = refused.as_deref().map_err(|status| *status);
            return Reply::Now(answer.seal(refused, client.peer));
        }
        let ctx = client.ctx(Some(&query), None);
        match self.queries.ask(stream, &query, &ctx) {
            Asked::Answer(wire) => Reply::Now(answer.seal(Ok(wire), client.peer)),
            Asked::Later => Reply::Later(Envelope::Sealed(Box::new(answer))),
            Asked::Full => {
                self.kept.keep(stream, Opened { query, answer });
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
        match client.service.handler.admit_relay(&client.ctx(None, None)) {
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
#[path = "../../tests/unit/transport/http.rs"]
mod tests;
