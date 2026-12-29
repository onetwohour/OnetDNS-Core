//! HTTP/1.1 connections: the fallback for clients without h2, and the first request on a shared
//! listener.

use std::io::{Read, Write};
use std::ops::Deref;
use std::sync::Arc;

use onetdns_core::memory::{Budget, Buffer, Share};

use super::oblivious::{
    route_oblivious, route_ohttp, Oblivious, ObliviousHttp, Route, ODOH_CONFIGS_PATH,
    OHTTP_GATEWAY_PATH,
};
use super::target::{get_dns_param, match_doh_path};
use super::web::serves_dns;
use super::{
    field_pairs, find_sub, AppResponse, DohAnswer, DohCacheControl, Media, StackStr,
    ALLOWED_METHODS, MAX_H2_RESPONSE, STATUS_BAD_GATEWAY, STATUS_BAD_REQUEST,
    STATUS_METHOD_NOT_ALLOWED, STATUS_UNSUPPORTED_MEDIA_TYPE,
};
use crate::H2Error;

/// The longest request head read, its blank line included.
const MAX_H1_HEAD: usize = 16 * 1024;

const MAX_H1_BODY: usize = 64 * 1024;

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
    let (mut own, mut paid) = (Vec::new(), None);
    let requests = web.as_ref().map(|(_, requests)| *requests);
    let head_end = match read_head(stream, &mut own, &mut paid, requests)? {
        Ok(end) => end,
        Err(status) => return write_h1_status(stream, status),
    };
    let buf: &[u8] = paid.as_deref().unwrap_or(&own);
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
            *web = paid;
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
    let query = match head.method {
        b"POST" => {
            let length = match head.post_body_length() {
                Ok(length) => length,
                Err(status) => return write_h1_status(stream, status),
            };
            let Some(body) = read_h1_body(stream, received, length)? else {
                return write_h1_status(stream, STATUS_BAD_REQUEST);
            };
            Some(body)
        }
        b"GET" => {
            if head.content_length.is_some_and(|length| length != 0) || !received.is_empty() {
                return write_h1_status(stream, STATUS_BAD_REQUEST);
            }
            get_dns_param(head.target)
        }
        _ => return write_h1_status(stream, STATUS_METHOD_NOT_ALLOWED),
    };

    let body_of = |kind| {
        query
            .as_deref()
            .filter(|_| head.method == b"POST" && head.content_type == Some(kind))
    };
    match route_ohttp(
        head.method,
        head.target,
        body_of(Media::OhttpRequest),
        ohttp,
    ) {
        Route::Doh => {}
        Route::Respond(response) => return write_h1_app_response(stream, response),
        Route::Drop => return Ok(()),
    }
    match route_oblivious(
        head.method,
        head.target,
        body_of(Media::Oblivious),
        expected_path,
        oblivious,
    ) {
        Route::Doh => {}
        Route::Respond(response) => return write_h1_app_response(stream, response),
        Route::Drop => return Ok(()),
    }
    let Some(token) = token else {
        return write_h1_status(stream, "404");
    };

    match query {
        Some(q) if !q.is_empty() => match handler(&q, token) {
            Ok(Some(answer)) if answer.body.len() <= MAX_H2_RESPONSE => {
                write_h1_response(stream, &answer.body, answer.max_age)
            }
            Ok(Some(_)) => write_h1_status(stream, STATUS_BAD_GATEWAY),
            Ok(None) => Ok(()),
            Err(status) => write_h1_status(stream, status),
        },
        _ => write_h1_status(stream, STATUS_BAD_REQUEST),
    }
}

/// [`read_h1_head`] into `own`, or on a listener shared with the web server into `paid`, which its
/// `requests` pay for: until it is routed, the head may take the web server's memory.
fn read_head<S: Read>(
    stream: &mut S,
    own: &mut Vec<u8>,
    paid: &mut Option<Buffer>,
    requests: Option<&Arc<Budget>>,
) -> Result<Result<usize, &'static str>, H2Error> {
    let Some(requests) = requests else {
        return read_h1_head(stream, own, MAX_H1_HEAD, |own, bytes| {
            own.extend_from_slice(bytes);
            Ok(())
        });
    };
    let limit = requests.limit();
    let paid = paid.insert(Buffer::new(Share::new(Arc::clone(requests))));
    read_h1_head(stream, paid, limit, |paid, bytes| {
        if paid.len() + bytes.len() > limit {
            Err("431")
        } else if paid.extend(bytes, limit) {
            Ok(())
        } else {
            // Once others are answered, the web server's memory may hold it.
            Err("503")
        }
    })
}

/// Reads into `buf` until the head ends and returns where, or the refusing status: 431 past `max`
/// bytes, or `append`'s. Only new bytes are searched, so a byte at a time costs linear time.
fn read_h1_head<S: Read, B: Deref<Target = [u8]>>(
    stream: &mut S,
    buf: &mut B,
    max: usize,
    mut append: impl FnMut(&mut B, &[u8]) -> Result<(), &'static str>,
) -> Result<Result<usize, &'static str>, H2Error> {
    const END: &[u8] = b"\r\n\r\n";
    let mut chunk = [0u8; 1024];
    let mut searched = 0;
    loop {
        if let Some(at) = find_sub(&buf[searched..], END) {
            let end = searched + at;
            return Ok(if end + END.len() <= max {
                Ok(end)
            } else {
                Err("431")
            });
        }
        if buf.len() > max {
            return Ok(Err("431"));
        }
        // The end may straddle the next read.
        searched = buf.len().saturating_sub(END.len() - 1);
        let read = stream.read(&mut chunk).map_err(|_| H2Error::Io)?;
        if read == 0 {
            return Err(H2Error::Closed);
        }
        if let Err(status) = append(buf, &chunk[..read]) {
            return Ok(Err(status));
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
        if !matches!(
            self.content_type,
            Some(Media::Dns | Media::Oblivious | Media::OhttpRequest)
        ) {
            return Err(STATUS_UNSUPPORTED_MEDIA_TYPE);
        }
        let length = self.content_length.ok_or("411")?;
        if length > MAX_H1_BODY {
            return Err("413");
        }
        Ok(length)
    }
}

/// The `length`-byte body, of which `received` came with the head. None when the peer sends more
/// than `length` or closes first.
fn read_h1_body<S: Read>(
    stream: &mut S,
    received: &[u8],
    length: usize,
) -> Result<Option<Vec<u8>>, H2Error> {
    if received.len() > length {
        return Ok(None);
    }
    let mut body = received.to_vec();
    let mut chunk = [0u8; 1024];
    while body.len() < length {
        let wanted = (length - body.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..wanted]).map_err(|_| H2Error::Io)?;
        if read == 0 {
            return Ok(None);
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(Some(body))
}

fn write_h1_response<S: Write>(stream: &mut S, body: &[u8], max_age: u32) -> Result<(), H2Error> {
    let cache_control = DohCacheControl(max_age).value();
    let fields = [
        ("Content-Type", "application/dns-message"),
        ("Cache-Control", cache_control.as_str()),
    ];
    write_h1(stream, "200", fields.into_iter(), body)
}

fn write_h1_app_response<S: Write>(stream: &mut S, response: AppResponse) -> Result<(), H2Error> {
    match response {
        AppResponse::Status(status) => write_h1_status(stream, status),
        AppResponse::Dns(answer) => write_h1_response(stream, &answer.body, answer.max_age),
        AppResponse::Http(reply) => write_h1(
            stream,
            &reply.status,
            field_pairs(&reply.fields),
            &reply.body,
        ),
        // Every HTTP/1.1 response here closes the connection, which then carries nothing else.
        AppResponse::Reset => Ok(()),
    }
}

fn write_h1_status<S: Write>(stream: &mut S, status: &str) -> Result<(), H2Error> {
    // A 405 must list the accepted methods, or the client cannot know what to retry with.
    let allow = (status == STATUS_METHOD_NOT_ALLOWED).then_some(("Allow", ALLOWED_METHODS));
    write_h1(stream, status, allow.into_iter(), &[])
}

/// Writes a response that closes the connection. It goes out in one write, because a TLS stream
/// seals each write in records of its own.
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
    let mut response = Vec::with_capacity(
        "HTTP/1.1 ".len()
            + status.len()
            + 1
            + reason.len()
            + 2
            + fields.clone().map(line).sum::<usize>()
            + last.into_iter().map(line).sum::<usize>()
            + 2
            + body.len(),
    );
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
    response.extend_from_slice(body);
    stream.write_all(&response).map_err(|_| H2Error::Io)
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
mod tests;
