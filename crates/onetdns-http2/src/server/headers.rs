//! HTTP/2 request headers: the rules every request follows, and the checks a DoH request adds.

use super::{Media, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED, STATUS_UNSUPPORTED_MEDIA_TYPE};
use crate::valid_header_field;

/// DoH queries are far smaller.
pub(super) const MAX_H2_BODY: usize = 64 * 1024;

/// Header checks shared by DoH and web requests.
pub(super) struct RequestHead<'a> {
    pub(super) method: &'a [u8],
    pub(super) path: &'a [u8],
    pub(super) authority: &'a [u8],
    pub(super) content_length: Option<usize>,
    content_type: Option<&'a [u8]>,
}

/// Pseudo-headers come before regular ones, once each. Loosening the order or duplicate rules is a
/// request smuggling path: a front end and this server would read the same bytes as different
/// requests.
pub(super) fn request_head(
    headers: &[(Vec<u8>, Vec<u8>)],
    max_body: usize,
) -> Result<RequestHead<'_>, &'static str> {
    let mut method = None;
    let mut scheme = None;
    let mut authority = None;
    let mut host = None;
    let mut path = None;
    let mut content_length = None;
    let mut content_type = None;
    let mut regular_seen = false;

    for (name, value) in headers {
        if !valid_header_field(name, value) {
            return Err(STATUS_BAD_REQUEST);
        }
        if name.starts_with(b":") {
            if regular_seen {
                return Err(STATUS_BAD_REQUEST);
            }
            let target = match name.as_slice() {
                b":method" => &mut method,
                b":scheme" => &mut scheme,
                b":authority" => &mut authority,
                b":path" => &mut path,
                _ => return Err(STATUS_BAD_REQUEST),
            };
            if target.replace(value.as_slice()).is_some() {
                return Err(STATUS_BAD_REQUEST);
            }
            continue;
        }

        regular_seen = true;
        if name.iter().any(u8::is_ascii_uppercase)
            || matches!(
                name.as_slice(),
                b"connection"
                    | b"proxy-connection"
                    | b"keep-alive"
                    | b"transfer-encoding"
                    | b"upgrade"
            )
        {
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
            if length > max_body || content_length.replace(length).is_some() {
                return Err(STATUS_BAD_REQUEST);
            }
        } else if name == b"content-type" {
            // A different type and a duplicated header mean different things. A duplicate is a
            // request smuggling path and stays 400; a different type is 415, so the client can fix
            // it.
            if content_type.replace(value.as_slice()).is_some() {
                return Err(STATUS_BAD_REQUEST);
            }
        } else if name == b"host" {
            if host.replace(value.as_slice()).is_some() {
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
        content_type,
    })
}

/// A content-length must match the body. The media type is that of a POST body; a GET has none.
pub(super) fn valid_doh_request_headers(
    headers: &[(Vec<u8>, Vec<u8>)],
    body_len: usize,
) -> Result<(&[u8], &[u8], Option<Media>), &'static str> {
    let RequestHead {
        method,
        path,
        content_length,
        content_type,
        ..
    } = request_head(headers, MAX_H2_BODY)?;
    match method {
        b"POST" => {
            if content_length.is_some_and(|length| length != body_len) {
                return Err(STATUS_BAD_REQUEST);
            }
            match content_type.map(Media::of) {
                Some(Media::Other) | None => Err(STATUS_UNSUPPORTED_MEDIA_TYPE),
                media => Ok((method, path, media)),
            }
        }
        b"GET" if body_len == 0 && content_length.is_none_or(|length| length == 0) => {
            Ok((method, path, None))
        }
        b"GET" => Err(STATUS_BAD_REQUEST),
        _ => Err(STATUS_METHOD_NOT_ALLOWED),
    }
}

#[cfg(test)]
mod tests;
