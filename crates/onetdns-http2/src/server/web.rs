//! A web server sharing the DoH listener: which requests are DNS, and the HTTP/1.1 the web
//! server reads and writes.

use std::borrow::Cow;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Buffer};

use super::headers::request_head;
use super::oblivious::{ObliviousHttp, ODOH_CONFIGS_PATH, OHTTP_GATEWAY_PATH};
use super::target::{get_dns_param, match_doh_path};
use super::{
    find_sub, HttpReply, Media, STATUS_BAD_REQUEST, STATUS_PAYLOAD_TOO_LARGE,
    STATUS_SERVICE_UNAVAILABLE,
};
use crate::{token_byte, valid_header_field, Fields};

/// A web server sharing a DoH listener. It gets non-DNS requests as HTTP/1.1; its HTTP/1.1
/// response is sent in the client's protocol.
pub trait Web {
    /// Pays for a request from its first body byte until it is answered; a body it cannot pay for
    /// resets the stream.
    fn requests(&self) -> &Arc<Budget>;

    /// `request` is a complete HTTP/1.1 request with Content-Length, paid for by a share of
    /// `requests`. An empty or unparsable response becomes 502.
    fn answer(&self, request: Buffer) -> Vec<u8>;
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
) -> Result<Buffer, &'static str> {
    let head = request_head(headers, limit)?;
    if head
        .content_length
        .is_some_and(|length| length != body.len())
        || !head.method.iter().all(|&byte| token_byte(byte))
        || !head.path.starts_with(b"/")
        || !head.path.iter().all(u8::is_ascii_graphic)
    {
        return Err(STATUS_BAD_REQUEST);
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
        return Err(STATUS_PAYLOAD_TOO_LARGE);
    }
    // Appended, then turned to the front.
    if !body.extend(&out, length) {
        return Err(STATUS_SERVICE_UNAVAILABLE);
    }
    body.rotate_right(out.len());
    Ok(body)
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
            _ => fields.push((Cow::Owned(name), value.to_string())),
        }
    }
    let body = &response[end + 4..];
    if length.is_some_and(|length| length != body.len()) {
        return None;
    }
    Some(HttpReply {
        status: status.to_string(),
        fields,
        body: body.to_vec(),
    })
}

#[cfg(test)]
mod tests;
