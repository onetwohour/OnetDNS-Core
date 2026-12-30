//! Request headers: the rules every HTTP/2 request follows, and what a DoH request may carry.

use super::{
    Media, STATUS_BAD_REQUEST, STATUS_CONTENT_TOO_LARGE, STATUS_METHOD_NOT_ALLOWED,
    STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use crate::{is_connection_specific_field, valid_header_field, Fields};

/// Header checks shared by DoH and web requests.
pub(super) struct RequestHead<'a> {
    pub(super) method: &'a [u8],
    pub(super) path: &'a [u8],
    pub(super) authority: &'a [u8],
    pub(super) content_length: Option<usize>,
    pub(super) media: Option<Media>,
}

/// Pseudo-headers come before regular ones, once each. Loosening the order or duplicate rules is a
/// request smuggling path: a front end and this server would read the same bytes as different
/// requests.
pub(super) fn request_head(headers: &Fields) -> Result<RequestHead<'_>, &'static str> {
    let mut method = None;
    let mut scheme = None;
    let mut authority = None;
    let mut host = None;
    let mut path = None;
    let mut content_length = None;
    let mut media = None;
    let mut regular_seen = false;

    for (name, value) in headers.iter() {
        if !valid_header_field(name, value) {
            return Err(STATUS_BAD_REQUEST);
        }
        if name.starts_with(b":") {
            if regular_seen {
                return Err(STATUS_BAD_REQUEST);
            }
            let target = match name {
                b":method" => &mut method,
                b":scheme" => &mut scheme,
                b":authority" => &mut authority,
                b":path" => &mut path,
                _ => return Err(STATUS_BAD_REQUEST),
            };
            if target.replace(value).is_some() {
                return Err(STATUS_BAD_REQUEST);
            }
            continue;
        }

        regular_seen = true;
        if is_connection_specific_field(name) {
            return Err(STATUS_BAD_REQUEST);
        }
        if name == b"content-length" {
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err(STATUS_BAD_REQUEST);
            }
            let length = std::str::from_utf8(value)
                .ok()
                .and_then(|text| text.parse::<usize>().ok())
                .ok_or(STATUS_BAD_REQUEST)?;
            if content_length.replace(length).is_some() {
                return Err(STATUS_BAD_REQUEST);
            }
        } else if name == b"content-type" {
            // A different type and a duplicated header mean different things. A duplicate is a
            // request smuggling path and stays 400; a different type is 415, so the client can fix
            // it.
            if media.replace(Media::of(value)).is_some() {
                return Err(STATUS_BAD_REQUEST);
            }
        } else if name == b"host" {
            if host.replace(value).is_some() {
                return Err(STATUS_BAD_REQUEST);
            }
        } else if name == b"te" && value != b"trailers" {
            return Err(STATUS_BAD_REQUEST);
        }
    }

    let method = method.ok_or(STATUS_BAD_REQUEST)?;
    let path = path.ok_or(STATUS_BAD_REQUEST)?;
    let authority = authority.ok_or(STATUS_BAD_REQUEST)?;
    if scheme.ok_or(STATUS_BAD_REQUEST)? != b"https"
        || path.is_empty()
        || authority.is_empty()
        || host.is_some_and(|host| host != authority)
    {
        return Err(STATUS_BAD_REQUEST);
    }
    Ok(RequestHead {
        method,
        path,
        authority,
        content_length,
        media,
    })
}

/// What a DoH request carries, by its headers. Its errors are statuses to answer it with, the same
/// in every HTTP.
#[derive(Clone, Copy)]
pub(crate) struct Content {
    /// A POST has one, and a GET none.
    pub media: Option<Media>,
    /// The length it declares, or else the most its type allows.
    length: usize,
    declared: bool,
}

impl Content {
    pub fn of(
        method: &[u8],
        media: Option<Media>,
        declared: Option<usize>,
    ) -> Result<Self, &'static str> {
        let media = match method {
            b"GET" if declared.is_some_and(|length| length > 0) => return Err(STATUS_BAD_REQUEST),
            b"GET" => None,
            b"POST" if matches!(media, None | Some(Media::Other)) => {
                return Err(STATUS_UNSUPPORTED_MEDIA_TYPE)
            }
            b"POST" => media,
            _ => return Err(STATUS_METHOD_NOT_ALLOWED),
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

    pub fn declared(self) -> Option<usize> {
        self.declared.then_some(self.length)
    }

    /// The most it may grow to.
    pub fn limit(self) -> usize {
        self.length
    }

    /// Whether it may be `len` bytes long so far, or in all once it `ended`.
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

/// The request target of a whole DoH request and the media type of its body, which a GET does not
/// have, or the status to answer it with.
pub fn valid_doh_request_headers(
    headers: &Fields,
    body_len: usize,
) -> Result<(&[u8], Option<Media>), &'static str> {
    let head = request_head(headers)?;
    let content = Content::of(head.method, head.media, head.content_length)?;
    content.check(body_len, true)?;
    Ok((head.path, content.media))
}

#[cfg(test)]
#[path = "../../tests/unit/server/headers.rs"]
mod tests;
