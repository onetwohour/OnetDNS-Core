use std::borrow::Cow;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Buffer, Share};

use super::headers::RequestHead;
use super::oblivious::{ODOH_CONFIGS_PATH, OHTTP_GATEWAY_PATH};
use super::target::{get_dns_param, match_doh_path, path_of};
use super::{find_sub, AppResponse, HttpReply, Media, STATUS_BAD_GATEWAY};
use crate::line::{Kind, Line, Method};
use crate::{scratch, token_byte, Fields};

pub trait Web {
    fn requests(&self) -> &Arc<Budget>;

    fn refuse(&self, refusal: Refusal) -> Vec<u8>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    TooLarge(usize),
    Overloaded,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum NotRelayed {
    Malformed,
    Refused(Refusal),
}

/// `/` is the web server's too, so only a DoH request there is DNS.
pub(super) fn serves_dns(
    method: Method,
    target: &[u8],
    media: Option<Media>,
    doh_path: &str,
    relays: impl Fn(&[u8]) -> bool,
) -> bool {
    let path_only = path_of(target);
    if path_only == b"/" {
        return match method {
            Method::Get => scratch::lend(|query| get_dns_param(target, query).is_some()),
            Method::Post => media == Some(Media::Dns),
            Method::Other => false,
        };
    }
    path_only == ODOH_CONFIGS_PATH.as_bytes()
        || path_only == OHTTP_GATEWAY_PATH.as_bytes()
        || relays(path_only)
        || match_doh_path(target, doh_path).is_some()
}

pub(super) fn extend_body(
    web: &dyn Web,
    body: Option<Buffer>,
    more: &[u8],
) -> Result<Buffer, Refusal> {
    let budget = web.requests();
    let mut body = body.unwrap_or_else(|| Buffer::new(Share::new(budget.clone())));
    if body.extend(more, budget.limit()) {
        return Ok(body);
    }
    let bytes = body.len() + more.len();
    Err(if bytes > budget.limit() {
        Refusal::TooLarge(bytes)
    } else {
        Refusal::Overloaded
    })
}

/// RFC 9113: cookies are joined with "; ". The buffer already holds the body.
pub(super) fn web_request(
    headers: &Fields,
    mut body: Buffer,
    limit: usize,
) -> Result<Buffer, NotRelayed> {
    let lines = headers.iter().map(|(name, value)| Line::new(name, value));
    let head = lines.collect::<RequestHead>();
    head.method().map_err(|_| NotRelayed::Malformed)?;
    let length = head.content_length();
    let pseudo = [b":method".as_slice(), b":path", b":authority"];
    let [method, path, authority] = pseudo.map(|name| headers.get(name).unwrap_or_default());
    if length.is_some_and(|length| length != body.len())
        || !method.iter().all(|&byte| token_byte(byte))
        || !path.starts_with(b"/")
        || !path.iter().all(u8::is_ascii_graphic)
    {
        return Err(NotRelayed::Malformed);
    }
    let mut out = Vec::new();
    for part in [method, b" ", path, b" HTTP/1.1\r\nhost: ", authority] {
        out.extend_from_slice(part);
    }
    out.extend_from_slice(b"\r\n");
    let mut cookie = Vec::new();
    for (name, value) in headers.iter().filter(|(name, _)| !name.starts_with(b":")) {
        match name {
            b"host" | b"content-length" | b"te" => {}
            b"cookie" => {
                if !cookie.is_empty() {
                    cookie.extend_from_slice(b"; ");
                }
                cookie.extend_from_slice(value);
            }
            _ => {
                for part in [name, b": ", value, b"\r\n"] {
                    out.extend_from_slice(part);
                }
            }
        }
    }
    if !cookie.is_empty() {
        for part in [b"cookie: ".as_slice(), &cookie, b"\r\n"] {
            out.extend_from_slice(part);
        }
    }
    if !body.is_empty() || length.is_some() {
        out.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    let length = body.len() + out.len();
    if length > limit {
        return Err(NotRelayed::Refused(Refusal::TooLarge(body.len())));
    }
    // Appended, then turned to the front.
    if !body.extend(&out, length) {
        return Err(NotRelayed::Refused(Refusal::Overloaded));
    }
    body.rotate_right(out.len());
    Ok(body)
}

pub(super) fn relayed(response: &[u8]) -> AppResponse<'static> {
    web_reply(response).map_or(AppResponse::Status(STATUS_BAD_GATEWAY), AppResponse::Http)
}

/// None for a 1xx.
pub(super) fn web_reply(response: &[u8]) -> Option<HttpReply> {
    let end = find_sub(response, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&response[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.strip_prefix("HTTP/1.1 ")?.get(..3)?;
    if !status.bytes().all(|byte| byte.is_ascii_digit()) || status < "200" {
        return None;
    }
    let mut fields = Vec::new();
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches([' ', '\t']);
        if Line::new(name.as_bytes(), value.as_bytes()).kind == Kind::Malformed {
            return None;
        }
        match name.as_str() {
            "content-length" => length = Some(value.parse::<usize>().ok()?),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" => {}
            _ => fields.push((Cow::Owned(name), Cow::Owned(value.to_owned()))),
        }
    }
    let body = &response[end + 4..];
    if length.is_some_and(|length| length != body.len()) {
        return None;
    }
    Some(HttpReply {
        status: Cow::Owned(status.to_owned()),
        fields: Cow::Owned(fields),
        body: body.to_vec(),
    })
}

#[cfg(test)]
#[path = "../../tests/unit/server/web.rs"]
mod tests;
