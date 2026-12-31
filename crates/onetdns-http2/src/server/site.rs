use onetdns_core::memory::Buffer;

use super::oblivious::{oblivious, Oblivious};
use super::target::{get_dns_param, match_doh_path};
use super::web::{extend_body, relayed, serves_dns, web_request, NotRelayed, Web};
use super::{AppResponse, Media, STATUS_BAD_REQUEST};
use crate::line::Method;
use crate::{scratch, Fields};

pub trait Site {
    /// What turns the answer that comes later into the response.
    type Envelope;

    fn doh_path(&self) -> &str;

    fn web(&self) -> Option<&dyn Web>;

    fn relays(&self, path: &[u8]) -> bool;

    fn ask(&mut self, stream: u32, request: Request<'_>) -> Reply<'_, Self::Envelope>;
}

pub enum Request<'a> {
    Dns {
        query: &'a [u8],
        token: Option<&'a str>,
    },
    Oblivious(Oblivious<'a>),
    Web(Buffer),
}

pub enum Reply<'a, E> {
    Now(AppResponse<'a>),
    Later(E),
    Full,
    /// A 5xx would make the client ask again.
    Silent,
}

impl<E> Reply<'_, E> {
    pub(super) fn status(status: &'static str) -> Self {
        Reply::Now(AppResponse::Status(status))
    }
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

pub(super) fn is_for_web(
    site: &impl Site,
    method: Method,
    target: &[u8],
    media: Option<Media>,
) -> bool {
    let relays = |path: &[u8]| site.relays(path);
    site.web().is_some() && !serves_dns(method, target, media, site.doh_path(), relays)
}

/// Empty for the DoH path, which most requests name.
pub fn target_to_keep<'t>(doh_path: &str, target: &'t [u8], media: Option<Media>) -> &'t [u8] {
    if media == Some(Media::Dns) && match_doh_path(target, doh_path) == Some(None) {
        &[]
    } else {
        target
    }
}

pub fn ask<'s, S: Site>(
    site: &'s mut S,
    stream: u32,
    target: &[u8],
    media: Option<Media>,
    body: &[u8],
) -> Reply<'s, S::Envelope> {
    match oblivious(target, media, body, site.doh_path()) {
        Some(Ok(request)) => return site.ask(stream, Request::Oblivious(request)),
        Some(Err(refused)) => return Reply::Now(refused),
        None => {}
    }
    let token = match match_doh_path(target, site.doh_path()) {
        Some(token) => token,
        None if target.is_empty() => None,
        None => return Reply::status("404"),
    };
    scratch::lend(|decoded| {
        let query = if media.is_some() {
            Some(body).filter(|body| !body.is_empty())
        } else {
            get_dns_param(target, decoded)
        };
        match query {
            Some(query) => site.ask(stream, Request::Dns { query, token }),
            None => Reply::status(STATUS_BAD_REQUEST),
        }
    })
}

pub(super) fn ask_web<'s, S: Site>(
    site: &'s mut S,
    stream: u32,
    headers: &Fields,
    body: Option<Buffer>,
    last: &[u8],
) -> Reply<'s, S::Envelope> {
    let Some(web) = site.web() else {
        return Reply::status("404");
    };
    let request = extend_body(web, body, last)
        .map_err(NotRelayed::Refused)
        .and_then(|body| web_request(headers, body, web.requests().limit()));
    match request {
        Ok(request) => site.ask(stream, Request::Web(request)),
        Err(NotRelayed::Refused(refusal)) => Reply::Now(relayed(&web.refuse(refusal))),
        Err(NotRelayed::Malformed) => Reply::status(STATUS_BAD_REQUEST),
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
