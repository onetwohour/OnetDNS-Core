use super::{
    Media, STATUS_BAD_REQUEST, STATUS_CONTENT_TOO_LARGE, STATUS_METHOD_NOT_ALLOWED,
    STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use crate::{is_connection_specific_field, valid_header_field, Fields};

pub(super) struct RequestHead<'a> {
    pub(super) method: &'a [u8],
    pub(super) path: &'a [u8],
    pub(super) authority: &'a [u8],
    pub(super) content_length: Option<usize>,
    pub(super) media: Option<Media>,
}

/// RFC 9113: before the regular fields, once each. Leniency here smuggles requests.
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
            // A second one could smuggle a request, so that is 400; another type is 415.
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

#[derive(Clone, Copy)]
pub(crate) struct Content {
    pub media: Option<Media>,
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

    pub fn limit(self) -> usize {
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
