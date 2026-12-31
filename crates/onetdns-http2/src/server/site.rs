use onetdns_core::memory::Buffer;

use super::h1::write_app_response;
use super::oblivious::{
    route_oblivious, route_ohttp, Oblivious, ObliviousHttp, Route, ODOH_CONFIGS_PATH,
    OHTTP_GATEWAY_PATH,
};
use super::target::{get_dns_param, match_doh_path, path_of};
use super::web::{extend_body, relayed, serves_dns, web_request, NotRelayed, Web};
use super::{AppResponse, Media, STATUS_BAD_REQUEST};
use crate::Fields;

pub trait Site {
    fn doh_path(&self) -> &str;

    fn web(&self) -> Option<&dyn Web>;

    fn oblivious(&self) -> bool;

    fn relays(&self, path: &[u8]) -> bool;

    fn ask(&mut self, stream: u32, request: Request<'_>) -> Reply<'_>;
}

pub enum Request<'a> {
    Dns {
        query: &'a [u8],
        token: Option<&'a str>,
    },
    Errand(Errand),
    Web(Buffer),
}

pub enum Reply<'a> {
    Dns {
        wire: &'a [u8],
        max_age: u32,
    },
    Status(&'static str),
    /// Empty ends the request alone, unanswered.
    Http(Vec<u8>),
    LaterDns,
    LaterHttp,
    Full,
    /// A 5xx would make the client ask again.
    Silent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Need {
    Input,
    Room,
    Output,
    /// HTTP/1.1 only.
    Web,
    End,
}

pub struct Errand {
    target: Vec<u8>,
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

    pub fn held(&self) -> usize {
        self.target.capacity() + self.body.capacity()
    }

    /// Empty ends the request alone; None ends the connection.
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

pub(super) fn is_for_web(
    site: &impl Site,
    method: &[u8],
    target: &[u8],
    media: Option<Media>,
) -> bool {
    let relays = |path: &[u8]| site.relays(path);
    site.web().is_some() && !serves_dns(method, target, media, site.doh_path(), relays)
}

pub(super) fn target_to_keep<'t>(
    site: &impl Site,
    target: &'t [u8],
    media: Option<Media>,
) -> &'t [u8] {
    let plain = || match_doh_path(target, site.doh_path()) == Some(None);
    if media == Some(Media::Dns) && plain() {
        &[]
    } else {
        target
    }
}

/// An empty `target` stands for the DoH path.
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
    let token = match match_doh_path(target, site.doh_path()) {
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

pub(super) fn extend_web(
    site: &impl Site,
    body: Option<Buffer>,
    more: &[u8],
) -> Result<Buffer, AppResponse<'static>> {
    let web = site.web().ok_or(AppResponse::Status("404"))?;
    extend_body(web, body, more).map_err(|refusal| relayed(&web.refuse(refusal)))
}
