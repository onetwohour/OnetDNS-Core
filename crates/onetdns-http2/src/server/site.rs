//! What an HTTP connection asks of the listener it came to, and what it needs before it goes on.

use std::time::{Duration, Instant};

use onetdns_core::memory::Buffer;

use super::h1::write_app_response;
use super::oblivious::{
    route_oblivious, route_ohttp, Oblivious, ObliviousHttp, Route, ODOH_CONFIGS_PATH,
    OHTTP_GATEWAY_PATH,
};
use super::target::{get_dns_param, match_doh_path};
use super::web::{extend_body, relayed, serves_dns, web_request, NotRelayed, Web};
use super::{AppResponse, Media, MAX_DNS_MESSAGE, STATUS_BAD_REQUEST};
use crate::Fields;

/// What a listener serves. A connection routes each request and frames its answer.
pub trait Site {
    fn doh_path(&self) -> &str;

    /// The web server that shares the listener.
    fn web(&self) -> Option<&dyn Web>;

    /// Whether it serves Oblivious DoH or Oblivious HTTP.
    fn oblivious(&self) -> bool;

    /// Whether `path`, without its query, is an Oblivious HTTP relay resource.
    fn relays(&self, path: &[u8]) -> bool;

    /// `stream` tells apart the requests of one connection.
    fn ask(&mut self, stream: u32, request: Request<'_>) -> Reply<'_>;
}

pub enum Request<'a> {
    Dns {
        query: &'a [u8],
        /// The path segment that names the client.
        token: Option<&'a str>,
    },
    Errand(Errand),
    /// A whole HTTP/1.1 request for the web server, with Content-Length.
    Web(Buffer),
}

pub enum Reply<'a> {
    Dns {
        wire: &'a [u8],
        /// Cache-Control max-age, in seconds.
        max_age: u32,
    },
    Status(&'static str),
    /// A whole HTTP/1.1 response. An empty one ends the request alone, unanswered.
    Http(Vec<u8>),
    /// A DNS message will answer the request.
    LaterDns,
    /// A whole HTTP/1.1 response will answer the request.
    LaterHttp,
    /// Nothing was done with the query. The connection asks again once `Need::Room` is met.
    Full,
    /// No answer comes, and the connection ends. A 5xx would make the client ask again.
    Silent,
}

/// What a connection needs before it goes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Input,
    /// Room for the request it asked last.
    Room,
    /// To have its output taken.
    Output,
    /// The web server to take it over, with the input left unused. HTTP/1.1 only.
    Leave,
    /// Nothing. It carries no more requests.
    End,
}

/// A request for the Oblivious services, which take long enough to run elsewhere.
pub struct Errand {
    target: Vec<u8>,
    /// Of a POST; a GET has none.
    media: Option<Media>,
    body: Vec<u8>,
}

impl Errand {
    fn of(target: &[u8], media: Option<Media>, body: &[u8]) -> Option<Self> {
        let theirs = match media {
            Some(media) => matches!(media, Media::Oblivious | Media::OhttpRequest),
            None => {
                let path = path_of(target);
                path == ODOH_CONFIGS_PATH.as_bytes() || path == OHTTP_GATEWAY_PATH.as_bytes()
            }
        };
        theirs.then(|| Self {
            target: target.to_vec(),
            media,
            body: body.to_vec(),
        })
    }

    /// The bytes it holds.
    pub fn held(&self) -> usize {
        self.target.capacity() + self.body.capacity()
    }

    /// The HTTP/1.1 response, empty to end the request alone. None ends the connection.
    pub fn run(
        &self,
        doh_path: &str,
        oblivious: Option<&dyn Oblivious>,
        ohttp: Option<&dyn ObliviousHttp>,
    ) -> Option<Vec<u8>> {
        let method: &[u8] = self.media.map_or(b"GET", |_| b"POST");
        let body_of = |kind| (self.media == Some(kind)).then_some(&self.body[..]);
        let route =
            route_ohttp(method, &self.target, body_of(Media::OhttpRequest), ohttp).or_else(|| {
                let message = body_of(Media::Oblivious);
                route_oblivious(method, &self.target, message, doh_path, oblivious)
            });
        let response = match route {
            Route::Respond(response) => response,
            Route::Doh => AppResponse::Status("404"),
            Route::Drop => return None,
        };
        let mut out = Vec::new();
        write_app_response(&mut out, response);
        Some(out)
    }
}

pub(super) fn path_of(target: &[u8]) -> &[u8] {
    target.split(|&b| b == b'?').next().unwrap_or(b"")
}

/// Whether a request is for the web server of `site`.
pub(super) fn is_for_web(
    site: &impl Site,
    method: &[u8],
    target: &[u8],
    media: Option<Media>,
) -> bool {
    let relays = |path: &[u8]| site.relays(path);
    site.web().is_some() && !serves_dns(method, target, media, site.doh_path(), relays)
}

/// What `ask` needs of `target`, which is nothing for a query to the DoH path itself.
pub(super) fn target_to_keep<'t>(
    site: &impl Site,
    target: &'t [u8],
    media: Option<Media>,
) -> &'t [u8] {
    let plain = || match_doh_path(path_of(target), site.doh_path()) == Some(None);
    if media == Some(Media::Dns) && plain() {
        &[]
    } else {
        target
    }
}

/// Asks `site` for a request whose headers and body passed the checks of its protocol. A POST has
/// a media type, and a GET none. An empty `target` stands for the DoH path.
pub(super) fn ask<'s, S: Site>(
    site: &'s mut S,
    stream: u32,
    target: &[u8],
    media: Option<Media>,
    body: &[u8],
) -> Reply<'s> {
    if let Some(errand) = Errand::of(target, media, body) {
        if site.oblivious() {
            return site.ask(stream, Request::Errand(errand));
        }
        let refused = errand.run(site.doh_path(), None, None);
        return refused.map_or(Reply::Silent, Reply::Http);
    }
    let token = match match_doh_path(path_of(target), site.doh_path()) {
        Some(token) => token,
        None if target.is_empty() => None,
        None => return Reply::Status("404"),
    };
    let from_target;
    let query = if media.is_some() {
        body
    } else {
        from_target = get_dns_param(target).unwrap_or_default();
        &from_target
    };
    if query.is_empty() {
        return Reply::Status(STATUS_BAD_REQUEST);
    }
    site.ask(stream, Request::Dns { query, token })
}

/// Asks the web server of `site` a request whose body ends with `last`.
pub(super) fn ask_web<'s, S: Site>(
    site: &'s mut S,
    stream: u32,
    headers: &Fields,
    body: Option<Buffer>,
    last: &[u8],
) -> Reply<'s> {
    let Some(web) = site.web() else {
        return Reply::Status("404");
    };
    let request = extend_body(web, body, last)
        .map_err(NotRelayed::Refused)
        .and_then(|body| web_request(headers, body, web.requests().limit()));
    match request {
        Ok(request) => site.ask(stream, Request::Web(request)),
        Err(NotRelayed::Refused(refusal)) => Reply::Http(web.refuse(refusal)),
        Err(NotRelayed::Malformed) => Reply::Status(STATUS_BAD_REQUEST),
    }
}

/// The body of a web request with `more` after it, or the answer to a request that must not go on.
pub(super) fn extend_web(
    site: &impl Site,
    body: Option<Buffer>,
    more: &[u8],
) -> Result<Buffer, AppResponse<'static>> {
    let web = site.web().ok_or(AppResponse::Status("404"))?;
    extend_body(web, body, more).map_err(|refusal| relayed(&web.refuse(refusal)))
}

/// When what the client has begun must be whole.
pub(super) struct Pace {
    patience: Duration,
    by: Option<Instant>,
}

impl Pace {
    /// `patience` is for the largest DNS message.
    pub(super) fn new(patience: Duration) -> Self {
        Self { patience, by: None }
    }

    pub(super) fn begin(&mut self, now: Instant) {
        self.by = Some(now + self.patience);
    }

    /// `bytes` that moved earn the client the time the largest DNS message gives for as many.
    pub(super) fn moved(&mut self, bytes: usize, now: Instant) {
        let earned = self.patience * bytes as u32 / MAX_DNS_MESSAGE as u32;
        let latest = now + self.patience;
        self.by = Some(self.by.map_or(latest, |by| (by + earned).min(latest)));
    }

    pub(super) fn rest(&mut self) {
        self.by = None;
    }

    pub(super) fn by(&self) -> Option<Instant> {
        self.by
    }
}
