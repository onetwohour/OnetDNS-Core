//! What an HTTP connection asks of the listener it came to, and what it needs before it goes on.

use std::time::{Duration, Instant};

use onetdns_core::memory::Buffer;

use super::h1::write_app_response;
use super::oblivious::{
    route_oblivious, route_ohttp, Oblivious, ObliviousHttp, Route, ODOH_CONFIGS_PATH,
    OHTTP_GATEWAY_PATH,
};
use super::target::{get_dns_param, match_doh_path};
use super::web::Web;
use super::{AppResponse, Media, MAX_DNS_MESSAGE, STATUS_BAD_REQUEST};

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
    post: bool,
    target: Vec<u8>,
    media: Option<Media>,
    body: Vec<u8>,
}

impl Errand {
    fn of(method: &[u8], target: &[u8], media: Option<Media>, body: &[u8]) -> Option<Self> {
        let post = method == b"POST";
        let theirs = if post {
            matches!(media, Some(Media::Oblivious | Media::OhttpRequest))
        } else {
            let path = path_of(target);
            path == ODOH_CONFIGS_PATH.as_bytes() || path == OHTTP_GATEWAY_PATH.as_bytes()
        };
        theirs.then(|| Self {
            post,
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
        let method: &[u8] = if self.post { b"POST" } else { b"GET" };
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

/// Asks `site` for a request whose method, headers and body passed the checks of its protocol.
pub(super) fn ask<'s, S: Site>(
    site: &'s mut S,
    stream: u32,
    method: &[u8],
    target: &[u8],
    media: Option<Media>,
    body: &[u8],
) -> Reply<'s> {
    if let Some(errand) = Errand::of(method, target, media, body) {
        if site.oblivious() {
            return site.ask(stream, Request::Errand(errand));
        }
        let refused = errand.run(site.doh_path(), None, None);
        return refused.map_or(Reply::Silent, Reply::Http);
    }
    let Some(token) = match_doh_path(path_of(target), site.doh_path()) else {
        return Reply::Status("404");
    };
    let from_target;
    let query = if method == b"POST" {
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
