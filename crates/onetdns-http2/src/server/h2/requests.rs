//! Requests that have not ended: what a connection keeps of them to ask the site once they do.

use onetdns_core::memory::{Buffer, Share};

use crate::server::site::{ask, ask_web, extend_web, Reply, Site};
use crate::server::{AppResponse, Content};
use crate::Fields;

pub(super) enum Arriving {
    Doh(DohRequest),
    Web(Box<WebRequest>),
}

pub(super) struct DohRequest {
    content: Content,
    /// What `ask` needs of the target, then the body so far.
    bytes: Vec<u8>,
    body_at: usize,
}

/// A request for the web server, whose budget pays for the body once some of it has come.
pub(super) struct WebRequest {
    headers: Fields,
    body: Option<Buffer>,
}

impl Arriving {
    /// None if `paid` cannot pay to keep `target`.
    pub(super) fn doh(content: Content, target: &[u8], paid: &Share) -> Option<Self> {
        let mut request = DohRequest {
            content,
            bytes: Vec::new(),
            body_at: 0,
        };
        let kept = request.extend(target, paid);
        request.body_at = target.len();
        kept.then_some(Arriving::Doh(request))
    }

    /// None if `paid` cannot pay to keep `headers`.
    pub(super) fn web(headers: &Fields, paid: &Share) -> Option<Self> {
        let request = Arriving::Web(Box::new(WebRequest {
            headers: headers.clone(),
            body: None,
        }));
        paid.resize(0, request.held()).then_some(request)
    }

    /// What the connection's share pays for.
    pub(super) fn held(&self) -> usize {
        match self {
            Arriving::Doh(request) => request.bytes.capacity(),
            Arriving::Web(request) => size_of::<WebRequest>() + request.headers.retained_bytes(),
        }
    }

    /// Keeps `more` of the body. False if `paid` cannot pay for it; an error is the answer to a
    /// request that must not go on.
    pub(super) fn extend(
        &mut self,
        site: &impl Site,
        more: &[u8],
        paid: &Share,
    ) -> Result<bool, AppResponse<'static>> {
        match self {
            Arriving::Doh(request) => {
                let len = request.body().len() + more.len();
                let checked = request.content.check(len, false);
                checked.map_err(AppResponse::Status)?;
                Ok(request.extend(more, paid))
            }
            Arriving::Web(request) => {
                request.body = Some(extend_web(site, request.body.take(), more)?);
                Ok(true)
            }
        }
    }

    /// Asks `site` the request, which ends with `last`. None if `paid` cannot pay to keep `last`.
    /// A query `site` has no room for is kept whole, to be asked again.
    pub(super) fn ask<'s, S: Site>(
        &mut self,
        site: &'s mut S,
        stream: u32,
        last: &[u8],
        paid: &Share,
    ) -> Option<Reply<'s>> {
        match self {
            Arriving::Doh(request) => request.ask(site, stream, last, paid),
            Arriving::Web(request) => {
                let body = request.body.take();
                Some(ask_web(site, stream, &request.headers, body, last))
            }
        }
    }
}

impl DohRequest {
    fn body(&self) -> &[u8] {
        &self.bytes[self.body_at..]
    }

    fn extend(&mut self, more: &[u8], paid: &Share) -> bool {
        let limit = self.body_at + self.content.limit();
        let fits = paid.reserve(&mut self.bytes, more.len(), limit);
        if fits {
            self.bytes.extend_from_slice(more);
        }
        fits
    }

    fn ask<'s, S: Site>(
        &mut self,
        site: &'s mut S,
        stream: u32,
        last: &[u8],
        paid: &Share,
    ) -> Option<Reply<'s>> {
        if let Err(status) = self.content.check(self.body().len() + last.len(), true) {
            return Some(Reply::Status(status));
        }
        // Copied only behind a body that came before it, or to wait for room.
        let whole = self.body().is_empty();
        if !whole && !self.extend(last, paid) {
            return None;
        }
        let body = if whole { last } else { self.body() };
        let target = &self.bytes[..self.body_at];
        let reply = ask(site, stream, target, self.content.media, body);
        let kept = !whole || !matches!(reply, Reply::Full) || self.extend(last, paid);
        kept.then_some(reply)
    }
}
