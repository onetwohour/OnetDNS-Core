//! HTTP/1.1 connections: the fallback for clients without h2, and the first request on a shared
//! listener.

use std::borrow::Cow;
use std::io::{Read, Write};
use std::sync::Arc;

use onetdns_core::memory::{Budget, Buffer, Share};

use super::oblivious::{
    route_oblivious, route_ohttp, Oblivious, ObliviousHttp, Route, ODOH_CONFIGS_PATH,
    OHTTP_GATEWAY_PATH,
};
use super::target::{get_dns_param, match_doh_path};
use super::web::serves_dns;
use super::{
    doh_budget, field_pairs, find_sub, AppResponse, DohAnswer, DohCacheControl, Media, StackStr,
    ALLOWED_METHODS, MAX_DNS_MESSAGE, STATUS_BAD_GATEWAY, STATUS_BAD_REQUEST,
    STATUS_CONTENT_TOO_LARGE, STATUS_METHOD_NOT_ALLOWED, STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use crate::wire::RECORD;
use crate::H2Error;

/// Fallback for clients that did not negotiate h2 in ALPN.
pub fn serve_doh_h1<S, H>(stream: &mut S, expected_path: &str, handler: H) -> Result<(), H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
{
    serve_doh_h1_with_deadline_reset(stream, expected_path, handler, |_| {}, None, None)
}

/// Only Content-Length bodies are accepted, not chunked. An encoding the front end reads
/// differently is a request smuggling path, so unsupported encodings are refused.
pub fn serve_doh_h1_with_deadline_reset<S, H, R>(
    stream: &mut S,
    expected_path: &str,
    handler: H,
    reset_deadline: R,
    oblivious: Option<&dyn Oblivious>,
    ohttp: Option<&dyn ObliviousHttp>,
) -> Result<(), H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
    R: FnMut(&mut S),
{
    serve_h1(
        stream,
        expected_path,
        handler,
        reset_deadline,
        oblivious,
        ohttp,
        None,
    )
}

/// `serve_doh_h1_with_deadline_reset` for a shared listener. A non-DNS request is not answered;
/// the bytes read so far come back, paid for by the web server's `requests`, for it to take over.
pub fn serve_shared_h1_with_deadline_reset<S, H, R>(
    stream: &mut S,
    expected_path: &str,
    handler: H,
    reset_deadline: R,
    oblivious: Option<&dyn Oblivious>,
    ohttp: Option<&dyn ObliviousHttp>,
    requests: &Arc<Budget>,
) -> Result<Option<Buffer>, H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
    R: FnMut(&mut S),
{
    let mut web = None;
    serve_h1(
        stream,
        expected_path,
        handler,
        reset_deadline,
        oblivious,
        ohttp,
        Some((&mut web, requests)),
    )?;
    Ok(web)
}

fn serve_h1<S, H, R>(
    stream: &mut S,
    expected_path: &str,
    handler: H,
    mut reset_deadline: R,
    oblivious: Option<&dyn Oblivious>,
    ohttp: Option<&dyn ObliviousHttp>,
    web: Option<(&mut Option<Buffer>, &Arc<Budget>)>,
) -> Result<(), H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
    R: FnMut(&mut S),
{
    reset_deadline(stream);
    // Until it is routed, a shared listener's request takes the web server's memory.
    let requests = web
        .as_ref()
        .map_or_else(doh_budget, |(_, requests)| Arc::clone(requests));
    let limit = requests.limit();
    let mut buf = Buffer::new(Share::new(requests));
    let head_end = match read_h1_head(stream, &mut buf, limit)? {
        Ok(end) => end,
        Err(status) => return write_h1_status(stream, status),
    };
    let Some(head) = H1Head::parse(&buf[..head_end]) else {
        return write_h1_status(stream, STATUS_BAD_REQUEST);
    };
    if let Some((web, _)) = web {
        if !serves_dns(
            head.method,
            head.target,
            head.content_type,
            expected_path,
            ohttp,
        ) {
            *web = Some(buf);
            return Ok(());
        }
    }

    let path_only = head.target.split(|&b| b == b'?').next().unwrap_or(b"");
    let is_configs = head.method == b"GET" && path_only == ODOH_CONFIGS_PATH.as_bytes();
    let token = match_doh_path(path_only, expected_path);
    if token.is_none()
        && !is_configs
        && path_only != OHTTP_GATEWAY_PATH.as_bytes()
        && !ohttp.is_some_and(|ohttp| ohttp.relays(path_only))
    {
        return write_h1_status(stream, "404");
    }

    let received = &buf[head_end + 4..];
    let body;
    let query = match head.method {
        b"POST" => {
            let length = match head.post_body_length() {
                Ok(length) => length,
                Err(status) => return write_h1_status(stream, status),
            };
            body = match read_h1_body(stream, received, length)? {
                Ok(body) => body,
                Err(status) => return write_h1_status(stream, status),
            };
            Some(Cow::Borrowed(&body[..]))
        }
        b"GET" => {
            if head.content_length.is_some_and(|length| length != 0) || !received.is_empty() {
                return write_h1_status(stream, STATUS_BAD_REQUEST);
            }
            get_dns_param(head.target).map(Cow::Owned)
        }
        _ => return write_h1_status(stream, STATUS_METHOD_NOT_ALLOWED),
    };

    let body_of = |kind| {
        query
            .as_deref()
            .filter(|_| head.method == b"POST" && head.content_type == Some(kind))
    };
    let (method, target) = (head.method, head.target);
    let route = route_ohttp(method, target, body_of(Media::OhttpRequest), ohttp).or_else(|| {
        let message = body_of(Media::Oblivious);
        route_oblivious(method, target, message, expected_path, oblivious)
    });
    match route {
        Route::Doh => {}
        Route::Respond(response) => {
            return write_h1_app_response(stream, response, Share::new(doh_budget()))
        }
        Route::Drop => return Ok(()),
    }
    let Some(token) = token else {
        return write_h1_status(stream, "404");
    };

    match query {
        Some(q) if !q.is_empty() => match handler(&q, token) {
            Ok(Some(answer)) if answer.body.len() <= MAX_DNS_MESSAGE => {
                write_h1_response(stream, &answer.body, answer.max_age)
            }
            Ok(Some(_)) => write_h1_status(stream, STATUS_BAD_GATEWAY),
            Ok(None) => Ok(()),
            Err(status) => write_h1_status(stream, status),
        },
        _ => write_h1_status(stream, STATUS_BAD_REQUEST),
    }
}

/// Reads into `buf` until the head ends and returns where, or the refusing status.
fn read_h1_head<S: Read>(
    stream: &mut S,
    buf: &mut Buffer,
    limit: usize,
) -> Result<Result<usize, &'static str>, H2Error> {
    const END: &[u8] = b"\r\n\r\n";
    let mut chunk = [0u8; 1024];
    let mut searched = 0;
    loop {
        if let Some(at) = find_sub(&buf[searched..], END) {
            return Ok(Ok(searched + at));
        }
        // The end may straddle the next read.
        searched = buf.len().saturating_sub(END.len() - 1);
        let read = stream.read(&mut chunk).map_err(|_| H2Error::Io)?;
        if read == 0 {
            return Err(H2Error::Closed);
        }
        if buf.len() + read > limit {
            return Ok(Err("431"));
        }
        if !buf.extend(&chunk[..read], limit) {
            return Ok(Err("503"));
        }
    }
}

/// What serving needs from a request head that passed the checks every request must pass.
struct H1Head<'a> {
    method: &'a [u8],
    target: &'a [u8],
    content_length: Option<usize>,
    content_type: Option<Media>,
}

impl<'a> H1Head<'a> {
    /// `head` stops before its blank line. None for a head that is malformed or that a front end
    /// could read another way, which is answered with 400.
    fn parse(head: &'a [u8]) -> Option<Self> {
        let bare_lf = head
            .iter()
            .enumerate()
            .any(|(index, &byte)| byte == b'\n' && (index == 0 || head[index - 1] != b'\r'));
        if bare_lf {
            return None;
        }
        let mut lines = head.split(|&b| b == b'\n').map(trim_cr);
        let mut request_line = lines.next()?.split(|&b| b == b' ');
        let (method, target, version) = (
            request_line.next()?,
            request_line.next()?,
            request_line.next()?,
        );
        if method.is_empty()
            || !target.starts_with(b"/")
            || version != b"HTTP/1.1"
            || request_line.next().is_some()
        {
            return None;
        }

        let mut parsed = Self {
            method,
            target,
            content_length: None,
            content_type: None,
        };
        let mut host_seen = false;
        for line in lines.filter(|line| !line.is_empty()) {
            let colon = line.iter().position(|&b| b == b':')?;
            let (name, value) = (&line[..colon], trim_ows(&line[colon + 1..]));
            if name.is_empty()
                || !name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-')
                || !value
                    .iter()
                    .all(|&b| b == b'\t' || (b >= b' ' && b != 0x7f))
            {
                return None;
            }
            if name.eq_ignore_ascii_case(b"host") {
                if host_seen || value.is_empty() {
                    return None;
                }
                host_seen = true;
            } else if name.eq_ignore_ascii_case(b"content-length") {
                if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                let length = std::str::from_utf8(value).ok()?.parse().ok()?;
                if parsed.content_length.replace(length).is_some() {
                    return None;
                }
            } else if name.eq_ignore_ascii_case(b"content-type") {
                if parsed.content_type.replace(Media::of(value)).is_some() {
                    return None;
                }
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                return None;
            }
        }
        host_seen.then_some(parsed)
    }

    /// The length of the POST body to read, or the status that refuses it.
    fn post_body_length(&self) -> Result<usize, &'static str> {
        let Some(media) = self.content_type.filter(|media| *media != Media::Other) else {
            return Err(STATUS_UNSUPPORTED_MEDIA_TYPE);
        };
        let length = self.content_length.ok_or("411")?;
        if media.max_body().is_some_and(|max| length > max) {
            return Err(STATUS_CONTENT_TOO_LARGE);
        }
        Ok(length)
    }
}

/// Reads the `length`-byte body, of which `received` came with the head, or the refusing status.
fn read_h1_body<S: Read>(
    stream: &mut S,
    received: &[u8],
    length: usize,
) -> Result<Result<Buffer, &'static str>, H2Error> {
    if received.len() > length {
        return Ok(Err(STATUS_BAD_REQUEST));
    }
    let requests = doh_budget();
    if length > requests.limit() {
        return Ok(Err(STATUS_CONTENT_TOO_LARGE));
    }
    let mut body = Buffer::new(Share::new(requests));
    let mut chunk = [0u8; 1024];
    let mut next = received;
    loop {
        if !body.extend(next, length) {
            return Ok(Err("503"));
        }
        if body.len() == length {
            return Ok(Ok(body));
        }
        let wanted = (length - body.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..wanted]).map_err(|_| H2Error::Io)?;
        if read == 0 {
            return Ok(Err(STATUS_BAD_REQUEST));
        }
        next = &chunk[..read];
    }
}

fn write_h1_response<S: Write>(stream: &mut S, body: &[u8], max_age: u32) -> Result<(), H2Error> {
    let cache_control = DohCacheControl(max_age).value();
    let fields = [
        ("Content-Type", "application/dns-message"),
        ("Cache-Control", cache_control.as_str()),
    ];
    write_h1(stream, "200", fields.into_iter(), body)
}

fn write_h1_app_response<S: Write>(
    stream: &mut S,
    response: AppResponse,
    paid: Share,
) -> Result<(), H2Error> {
    match response {
        AppResponse::Status(status) => write_h1_status(stream, status),
        AppResponse::Dns(answer) => write_h1_response(stream, &answer.body, answer.max_age),
        AppResponse::Http(reply) => match Buffer::adopt(paid, reply.body) {
            Ok(body) => write_h1(stream, &reply.status, field_pairs(&reply.fields), &body),
            Err(_) => write_h1_status(stream, "503"),
        },
        // Every HTTP/1.1 response here closes the connection, which then carries nothing else.
        AppResponse::Reset => Ok(()),
    }
}

fn write_h1_status<S: Write>(stream: &mut S, status: &str) -> Result<(), H2Error> {
    // A 405 must list the accepted methods, or the client cannot know what to retry with.
    let allow = (status == STATUS_METHOD_NOT_ALLOWED).then_some(("Allow", ALLOWED_METHODS));
    write_h1(stream, status, allow.into_iter(), &[])
}

/// Writes a response that closes the connection. The head and as much of the body as fills a TLS
/// record go out in one write, because a TLS stream seals each write in records of its own.
fn write_h1<'f, S: Write>(
    stream: &mut S,
    status: &str,
    fields: impl Iterator<Item = (&'f str, &'f str)> + Clone,
    body: &[u8],
) -> Result<(), H2Error> {
    let length = StackStr::<20>::new(body.len());
    let last = [("Content-Length", length.as_str()), ("Connection", "close")];
    let reason = reason(status);
    let line = |(name, value): (&str, &str)| name.len() + ": ".len() + value.len() + 2;
    let head = "HTTP/1.1 ".len()
        + status.len()
        + 1
        + reason.len()
        + 2
        + fields.clone().map(line).sum::<usize>()
        + last.into_iter().map(line).sum::<usize>()
        + 2;
    let (beside, rest) = body.split_at(body.len().min(RECORD.saturating_sub(head)));
    let mut response = Vec::with_capacity(head + beside.len());
    for part in ["HTTP/1.1 ", status, " ", reason, "\r\n"] {
        response.extend_from_slice(part.as_bytes());
    }
    let mut put = |(name, value): (&str, &str)| {
        for part in [name, ": ", value, "\r\n"] {
            response.extend_from_slice(part.as_bytes());
        }
    };
    fields.for_each(&mut put);
    last.into_iter().for_each(put);
    response.extend_from_slice(b"\r\n");
    response.extend_from_slice(beside);
    stream
        .write_all(&response)
        .and_then(|()| stream.write_all(rest))
        .map_err(|_| H2Error::Io)
}

/// The reason phrase after a status code. Clients read only the code.
fn reason(status: &str) -> &'static str {
    match status {
        "200" => "OK",
        "400" => "Bad Request",
        "401" => "Unauthorized",
        "403" => "Forbidden",
        "404" => "Not Found",
        "405" => "Method Not Allowed",
        "411" => "Length Required",
        "413" => "Payload Too Large",
        "415" => "Unsupported Media Type",
        "422" => "Unprocessable Content",
        "429" => "Too Many Requests",
        "431" => "Request Header Fields Too Large",
        "502" => "Bad Gateway",
        "503" => "Service Unavailable",
        "504" => "Gateway Timeout",
        _ => "Error",
    }
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// A field value without the spaces and tabs around it.
fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

#[cfg(test)]
#[path = "../../tests/unit/server/h1.rs"]
mod tests;
