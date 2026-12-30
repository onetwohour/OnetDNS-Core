//! A web server sharing the DoH listener: which requests are DNS, and the HTTP/1.1 the web
//! server reads and writes.

use std::borrow::Cow;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Buffer};

use super::headers::request_head;
use super::oblivious::{ObliviousHttp, ODOH_CONFIGS_PATH, OHTTP_GATEWAY_PATH};
use super::target::{get_dns_param, match_doh_path};
use super::{find_sub, AppResponse, HttpReply, Media, STATUS_BAD_GATEWAY};
use crate::{token_byte, valid_header_field, Fields};

/// A web server sharing a DoH listener. It gets non-DNS requests as HTTP/1.1; its HTTP/1.1
/// response is sent in the client's protocol.
pub trait Web {
    /// Pays for a request from its first body byte until it is answered; a request it cannot pay
    /// for goes to `refuse` instead of `answer`.
    fn requests(&self) -> &Arc<Budget>;

    /// `request` is a complete HTTP/1.1 request with Content-Length, paid for by a share of
    /// `requests`. An empty or unparsable response becomes 502.
    fn answer(&self, request: Buffer) -> Vec<u8>;

    /// The HTTP/1.1 response to a request `requests` cannot pay for, which the web server records
    /// as it records an HTTP/1.1 request it turns away for the same reason.
    fn refuse(&self, refusal: Refusal) -> Vec<u8>;
}

/// Why `requests` cannot pay for a web request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It needs more than all of it; the body has at least this many bytes.
    TooLarge(usize),
    /// Other requests hold what it needs; it fits once they are answered.
    Overloaded,
}

/// Why a complete web request did not reach the web server.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NotRelayed {
    /// HTTP/1.1 cannot carry it as it is: 400.
    Malformed,
    /// For the web server to answer.
    Refused(Refusal),
}

/// Whether a request on a shared listener is DNS: `doh_path` and below, and the Oblivious paths.
/// `/` is also the web server's, so there only `GET ?dns=` and POST application/dns-message are.
pub(super) fn serves_dns(
    method: &[u8],
    target: &[u8],
    media: Option<Media>,
    expected_path: &str,
    ohttp: Option<&dyn ObliviousHttp>,
) -> bool {
    let path_only = target.split(|&b| b == b'?').next().unwrap_or(b"");
    if path_only == b"/" {
        return match method {
            b"GET" => get_dns_param(target).is_some(),
            b"POST" => media == Some(Media::Dns),
            _ => false,
        };
    }
    path_only == ODOH_CONFIGS_PATH.as_bytes()
        || path_only == OHTTP_GATEWAY_PATH.as_bytes()
        || ohttp.is_some_and(|ohttp| ohttp.relays(path_only))
        || match_doh_path(path_only, expected_path).is_some()
}

/// `serves_dns` for HTTP/2 headers. No `:path` means malformed; the DoH checks reject it.
pub(super) fn h2_serves_dns(
    headers: &Fields,
    expected_path: &str,
    ohttp: Option<&dyn ObliviousHttp>,
) -> bool {
    let Some(path) = headers.get(b":path") else {
        return true;
    };
    serves_dns(
        headers.get(b":method").unwrap_or_default(),
        path,
        headers.get(b"content-type").map(Media::of),
        expected_path,
        ohttp,
    )
}

/// Converts an HTTP/2 request to HTTP/1.1 in the buffer that already holds its body, so the body is
/// never held twice; `limit` is all the memory for web requests. Cookies are joined with "; "
/// (RFC 9113). Method and path go into the request line, so spaces and control bytes are rejected.
pub(super) fn web_request(
    headers: &Fields,
    mut body: Buffer,
    limit: usize,
) -> Result<Buffer, NotRelayed> {
    let head = request_head(headers).map_err(|_| NotRelayed::Malformed)?;
    if head
        .content_length
        .is_some_and(|length| length != body.len())
        || !head.method.iter().all(|&byte| token_byte(byte))
        || !head.path.starts_with(b"/")
        || !head.path.iter().all(u8::is_ascii_graphic)
    {
        return Err(NotRelayed::Malformed);
    }
    let mut out = Vec::new();
    for part in [
        head.method,
        b" ",
        head.path,
        b" HTTP/1.1\r\nhost: ",
        head.authority,
    ] {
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
    if !body.is_empty() || head.content_length.is_some() {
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

/// The web server's HTTP/1.1 response as HTTP/2 sends it; one `web_reply` cannot convert is 502.
pub(super) fn relayed(response: &[u8]) -> AppResponse {
    web_reply(response).map_or(AppResponse::Status(STATUS_BAD_GATEWAY), AppResponse::Http)
}

/// Converts the web server's HTTP/1.1 response for HTTP/2: drops connection-specific headers and
/// recomputes content-length. `None` for anything else, including 1xx.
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
        if !valid_header_field(name.as_bytes(), value.as_bytes()) {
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
