use std::cell::Cell;
use std::mem::replace;

use super::{
    Media, MAX_DNS_MESSAGE, STATUS_BAD_REQUEST, STATUS_CONTENT_TOO_LARGE,
    STATUS_METHOD_NOT_ALLOWED, STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use crate::line::{Kind, Line, Method};
use crate::{decimal, Fields};

/// RFC 9113: before the regular fields, once each. Leniency here smuggles requests.
pub struct RequestHead {
    method: Option<Method>,
    https: bool,
    path: Vec<u8>,
    authority: Vec<u8>,
    host_seen: bool,
    content_length: Option<usize>,
    media: Option<Media>,
    regular_seen: bool,
    malformed: bool,
    lines: Option<Fields>,
}

impl RequestHead {
    const EMPTY: Self = Self {
        method: None,
        https: false,
        path: Vec::new(),
        authority: Vec::new(),
        host_seen: false,
        content_length: None,
        media: None,
        regular_seen: false,
        malformed: false,
        lines: None,
    };

    pub fn lend<T>(with: impl FnOnce(&mut Self) -> T) -> T {
        thread_local! {
            static HEAD: Cell<RequestHead> = const { Cell::new(RequestHead::EMPTY) };
        }
        let mut head = HEAD.replace(Self::EMPTY);
        let result = with(&mut head);
        head.lines = None;
        if head.held() <= MAX_DNS_MESSAGE {
            head.path.clear();
            head.authority.clear();
            HEAD.set(Self {
                path: head.path,
                authority: head.authority,
                ..Self::EMPTY
            });
        }
        result
    }

    pub(super) fn keep_lines(&mut self) {
        self.lines = Some(Fields::default());
    }

    pub(super) fn lines(&self) -> Option<&Fields> {
        self.lines.as_ref()
    }

    pub(super) fn held(&self) -> usize {
        let lines = self.lines.as_ref().map_or(0, Fields::retained_bytes);
        self.path.capacity() + self.authority.capacity() + lines
    }

    pub fn read(&mut self, line: Line<'_>) {
        if let Some(lines) = &mut self.lines {
            lines.push(line.name, line.value);
        }
        self.malformed |= !self.takes(line);
    }

    fn takes(&mut self, Line { kind, value, .. }: Line<'_>) -> bool {
        let pseudo = matches!(
            kind,
            Kind::Method(_) | Kind::Scheme { .. } | Kind::Authority | Kind::Path
        );
        if pseudo && self.regular_seen {
            return false;
        }
        self.regular_seen |= !pseudo;
        match kind {
            Kind::Method(method) => self.method.replace(method).is_none(),
            Kind::Scheme { https } => https && !replace(&mut self.https, true),
            Kind::Authority => fill(&mut self.authority, value),
            Kind::Path => fill(&mut self.path, value),
            Kind::Host => value == self.authority && !replace(&mut self.host_seen, true),
            Kind::ContentLength => {
                decimal(value).is_some_and(|length| self.content_length.replace(length).is_none())
            }
            // A second one could smuggle a request, so that is 400; another type is 415.
            Kind::ContentType(media) => self.media.replace(media).is_none(),
            Kind::Te { trailers } => trailers,
            Kind::Age | Kind::Other => true,
            Kind::Status | Kind::Connection | Kind::Malformed => false,
        }
    }

    pub(super) fn method(&self) -> Result<Method, &'static str> {
        let whole = self.https && !self.path.is_empty() && !self.authority.is_empty();
        self.method
            .filter(|_| whole && !self.malformed)
            .ok_or(STATUS_BAD_REQUEST)
    }

    pub(super) fn media(&self) -> Option<Media> {
        self.media
    }

    pub(super) fn content_length(&self) -> Option<usize> {
        self.content_length
    }

    pub fn target(&self) -> &[u8] {
        &self.path
    }

    pub fn content(&self) -> Result<Content, &'static str> {
        Content::of(self.method()?, self.media, self.content_length)
    }
}

impl<'a> FromIterator<Line<'a>> for RequestHead {
    fn from_iter<I: IntoIterator<Item = Line<'a>>>(lines: I) -> Self {
        let mut head = Self::EMPTY;
        lines.into_iter().for_each(|line| head.read(line));
        head
    }
}

fn fill(place: &mut Vec<u8>, value: &[u8]) -> bool {
    let first = place.is_empty() && !value.is_empty();
    if first {
        place.extend_from_slice(value);
    }
    first
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Content {
    pub media: Option<Media>,
    length: usize,
    declared: bool,
}

impl Content {
    pub(crate) fn of(
        method: Method,
        media: Option<Media>,
        declared: Option<usize>,
    ) -> Result<Self, &'static str> {
        let media = match method {
            Method::Get if declared.is_some_and(|length| length > 0) => {
                return Err(STATUS_BAD_REQUEST)
            }
            Method::Get => None,
            Method::Post if matches!(media, None | Some(Media::Other)) => {
                return Err(STATUS_UNSUPPORTED_MEDIA_TYPE)
            }
            Method::Post => media,
            Method::Other => return Err(STATUS_METHOD_NOT_ALLOWED),
        };
        let most = media.map_or(0, Media::max_body);
        if declared.is_some_and(|length| length > most) {
            return Err(STATUS_CONTENT_TOO_LARGE);
        }
        Ok(Self {
            media,
            length: declared.unwrap_or(most),
            declared: declared.is_some() || media.is_none(),
        })
    }

    pub(super) fn declared(self) -> Option<usize> {
        self.declared.then_some(self.length)
    }

    pub(super) fn limit(self) -> usize {
        self.length
    }

    pub fn check(self, len: usize, ended: bool) -> Result<(), &'static str> {
        let short = ended && self.declared && len < self.length;
        if len <= self.length && !short {
            Ok(())
        } else if self.declared {
            Err(STATUS_BAD_REQUEST)
        } else {
            Err(STATUS_CONTENT_TOO_LARGE)
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/server/headers.rs"]
mod tests;
