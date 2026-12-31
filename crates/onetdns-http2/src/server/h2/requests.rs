use onetdns_core::memory::Share;

use crate::server::site::{ask, ask_web, Reply, Site};
use crate::server::{AppResponse, Content, WebRequest};

pub(super) enum Arriving {
    Doh(DohRequest),
    Web(Option<Box<dyn WebRequest>>),
}

pub(super) struct DohRequest {
    content: Content,
    bytes: Vec<u8>,
    body_at: usize,
}

impl Arriving {
    pub(super) fn doh(content: Content, target: &[u8], body: &[u8], paid: &Share) -> Option<Self> {
        let mut bytes = Vec::new();
        let body_at = target.len();
        if !paid.reserve(&mut bytes, body_at + body.len(), body_at + content.limit()) {
            return None;
        }
        bytes.extend_from_slice(target);
        bytes.extend_from_slice(body);
        Some(Arriving::Doh(DohRequest {
            content,
            bytes,
            body_at,
        }))
    }

    pub(super) fn held(&self) -> usize {
        match self {
            Arriving::Doh(request) => request.bytes.capacity(),
            Arriving::Web(_) => 0,
        }
    }

    pub(super) fn extend(
        &mut self,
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
                let taken = request.as_mut().map(|request| request.take(more));
                taken.transpose().map(|taken| taken.is_some())
            }
        }
    }

    pub(super) fn ask<'s, S: Site>(
        &mut self,
        site: &'s mut S,
        stream: u32,
        last: &[u8],
        paid: &Share,
    ) -> Option<Reply<'s, S::Envelope>> {
        match self {
            Arriving::Doh(request) => request.ask(site, stream, last, paid),
            Arriving::Web(request) => Some(ask_web(site, stream, request.take()?, last)),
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
    ) -> Option<Reply<'s, S::Envelope>> {
        if let Err(status) = self.content.check(self.body().len() + last.len(), true) {
            return Some(Reply::status(status));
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
