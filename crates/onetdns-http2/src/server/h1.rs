//! HTTP/1.1 connections: the fallback for clients without h2, and the first request on a shared
//! listener.

use std::io::{Read, Write};

use super::oblivious::{
    route_oblivious, route_ohttp, Oblivious, ObliviousHttp, Route, ODOH_CONFIGS_PATH,
    OHTTP_GATEWAY_PATH,
};
use super::target::{get_dns_param, match_doh_path};
use super::web::serves_dns;
use super::{
    find_sub, AppResponse, DohAnswer, DohCacheControl, HttpReply, Media, ALLOWED_METHODS,
    MAX_H2_RESPONSE, STATUS_METHOD_NOT_ALLOWED,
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
/// the bytes read so far are returned so the web server can take over the connection. Until the
/// request is routed, its head may be as long as the web server reads, `web_head`.
pub fn serve_shared_h1_with_deadline_reset<S, H, R>(
    stream: &mut S,
    expected_path: &str,
    handler: H,
    reset_deadline: R,
    oblivious: Option<&dyn Oblivious>,
    ohttp: Option<&dyn ObliviousHttp>,
    web_head: usize,
) -> Result<Option<Vec<u8>>, H2Error>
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
        Some((&mut web, web_head)),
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
    web: Option<(&mut Option<Vec<u8>>, usize)>,
) -> Result<(), H2Error>
where
    S: Read + Write,
    H: Fn(&[u8], Option<&str>) -> Result<Option<DohAnswer>, &'static str>,
    R: FnMut(&mut S),
{
    reset_deadline(stream);
    let max_head = web.as_ref().map_or(MAX_H1_HEAD, |(_, web_head)| *web_head);
    let Some((buf, head_end)) = read_h1_head(stream, max_head)? else {
        return write_h1_status(stream, "431 Request Header Fields Too Large");
    };
    let Some(head) = H1Head::parse(&buf[..head_end]) else {
        return write_h1_status(stream, "400 Bad Request");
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
    let client_id = match_doh_path(path_only, expected_path);
    if client_id.is_none()
        && !is_configs
        && path_only != OHTTP_GATEWAY_PATH.as_bytes()
        && !ohttp.is_some_and(|ohttp| ohttp.relays(path_only))
    {
        return write_h1_status(stream, "404 Not Found");
    }

    let received = &buf[head_end + 4..];
    let query = match head.method {
        b"POST" => {
            let length = match head.post_body_length() {
                Ok(length) => length,
                Err(status) => return write_h1_status(stream, status),
            };
            let Some(body) = read_h1_body(stream, received, length)? else {
                return write_h1_status(stream, "400 Bad Request");
            };
            Some(body)
        }
        b"GET" => {
            if head.content_length.is_some_and(|length| length != 0) || !received.is_empty() {
                return write_h1_status(stream, "400 Bad Request");
            }
            get_dns_param(head.target)
        }
        _ => return write_h1_status(stream, "405 Method Not Allowed"),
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
    let Some(client_id) = client_id else {
        return write_h1_status(stream, "404 Not Found");
    };

    match query {
        Some(q) if !q.is_empty() => match handler(&q, client_id.as_deref()) {
            Ok(Some(answer)) if answer.body.len() <= MAX_H2_RESPONSE => {
                write_h1_response(stream, &answer.body, answer.max_age)
            }
            Ok(Some(_)) => write_h1_status(stream, "502 Bad Gateway"),
            Ok(None) => Ok(()),
            Err(status) => write_h1_status(stream, &h1_status_line(status)),
        },
        _ => write_h1_status(stream, "400 Bad Request"),
    }
}

/// Reads up to the blank line that ends the head, whose index comes back with the bytes read. None
/// when the head runs past `max_head`. Only new bytes are searched, so a peer sending one byte at a
/// time costs time linear in the head.
fn read_h1_head<S: Read>(
    stream: &mut S,
    max_head: usize,
) -> Result<Option<(Vec<u8>, usize)>, H2Error> {
    const END: &[u8] = b"\r\n\r\n";
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut searched = 0;
    loop {
        if let Some(at) = find_sub(&buf[searched..], END) {
            let end = searched + at;
            return Ok((end + END.len() <= max_head).then_some((buf, end)));
        }
        if buf.len() > max_head {
            return Ok(None);
        }
        // The end may straddle the next read.
        searched = buf.len().saturating_sub(END.len() - 1);
        let read = stream.read(&mut chunk).map_err(|_| H2Error::Io)?;
        if read == 0 {
            return Err(H2Error::Closed);
        }
        buf.extend_from_slice(&chunk[..read]);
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
            return Err("415 Unsupported Media Type");
        }
        let length = self.content_length.ok_or("411 Length Required")?;
        if length > MAX_H1_BODY {
            return Err("413 Payload Too Large");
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
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nCache-Control: {}\r\nConnection: close\r\n\r\n",
        body.len(),
        DohCacheControl(max_age)
    );
    stream.write_all(head.as_bytes()).map_err(|_| H2Error::Io)?;
    stream.write_all(body).map_err(|_| H2Error::Io)?;
    Ok(())
}

fn write_h1_app_response<S: Write>(stream: &mut S, response: AppResponse) -> Result<(), H2Error> {
    match response {
        AppResponse::Status(status) => write_h1_status(stream, &h1_status_line(status)),
        AppResponse::Dns(answer) => write_h1_response(stream, &answer.body, answer.max_age),
        AppResponse::Http(reply) | AppResponse::Web(reply) => write_h1_reply(stream, reply),
        // Every HTTP/1.1 response here closes the connection, which then carries nothing else.
        AppResponse::Reset => Ok(()),
    }
}

fn write_h1_reply<S: Write>(stream: &mut S, reply: HttpReply) -> Result<(), H2Error> {
    let mut head = format!("HTTP/1.1 {}\r\n", h1_status_line(&reply.status));
    for (name, value) in &reply.fields {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        reply.body.len()
    ));
    stream.write_all(head.as_bytes()).map_err(|_| H2Error::Io)?;
    stream.write_all(&reply.body).map_err(|_| H2Error::Io)
}

/// HTTP/1.1 status line text after the version. Clients read only the code.
fn h1_status_line(status: &str) -> String {
    let reason = match status {
        "200" => "OK",
        "400" => "Bad Request",
        "401" => "Unauthorized",
        "403" => "Forbidden",
        "404" => "Not Found",
        "415" => "Unsupported Media Type",
        "422" => "Unprocessable Content",
        "429" => "Too Many Requests",
        "502" => "Bad Gateway",
        "504" => "Gateway Timeout",
        _ => "Error",
    };
    format!("{status} {reason}")
}

fn write_h1_status<S: Write>(stream: &mut S, status: &str) -> Result<(), H2Error> {
    // A 405 must list the accepted methods, or the client cannot know what to retry with.
    let allow = if status.starts_with(STATUS_METHOD_NOT_ALLOWED) {
        format!("Allow: {ALLOWED_METHODS}\r\n")
    } else {
        String::new()
    };
    let head =
        format!("HTTP/1.1 {status}\r\n{allow}Content-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(head.as_bytes()).map_err(|_| H2Error::Io)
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
