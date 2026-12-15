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

#[expect(clippy::too_many_lines)]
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
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_sub(&buf, b"\r\n\r\n") {
            if pos + 4 > max_head {
                return write_h1_status(stream, "431 Request Header Fields Too Large");
            }
            break pos;
        }
        if buf.len() > max_head {
            return write_h1_status(stream, "431 Request Header Fields Too Large");
        }
        let n = stream.read(&mut tmp).map_err(|_| H2Error::Io)?;
        if n == 0 {
            return Err(H2Error::Closed);
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = &buf[..header_end];
    if head
        .iter()
        .enumerate()
        .any(|(index, &byte)| byte == b'\n' && (index == 0 || head[index - 1] != b'\r'))
    {
        return write_h1_status(stream, "400 Bad Request");
    }
    let mut lines = head.split(|&b| b == b'\n');
    let req_line = trim_cr(lines.next().unwrap_or(&[]));
    let mut rl = req_line.split(|&b| b == b' ');
    let method = rl.next().unwrap_or(&[]);
    let target = rl.next().unwrap_or(&[]);
    let version = rl.next().unwrap_or(&[]);
    if method.is_empty()
        || !target.starts_with(b"/")
        || version != b"HTTP/1.1"
        || rl.next().is_some()
    {
        return write_h1_status(stream, "400 Bad Request");
    }

    let mut content_length: Option<usize> = None;
    let mut content_type: Option<Media> = None;
    let mut host_seen = false;
    let mut transfer_encoding = false;
    for line in lines {
        let line = trim_cr(line);
        if line.is_empty() {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return write_h1_status(stream, "400 Bad Request");
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'-') {
            return write_h1_status(stream, "400 Bad Request");
        }
        let mut value = &line[colon + 1..];
        while value
            .first()
            .is_some_and(|&byte| matches!(byte, b' ' | b'\t'))
        {
            value = &value[1..];
        }
        while value
            .last()
            .is_some_and(|&byte| matches!(byte, b' ' | b'\t'))
        {
            value = &value[..value.len() - 1];
        }
        if !value
            .iter()
            .all(|&byte| byte == b'\t' || (byte >= b' ' && byte != 0x7f))
        {
            return write_h1_status(stream, "400 Bad Request");
        }
        if name.eq_ignore_ascii_case(b"host") {
            if host_seen || value.is_empty() {
                return write_h1_status(stream, "400 Bad Request");
            }
            host_seen = true;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return write_h1_status(stream, "400 Bad Request");
            }
            let Some(parsed) = std::str::from_utf8(value)
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
            else {
                return write_h1_status(stream, "400 Bad Request");
            };
            if content_length.replace(parsed).is_some() {
                return write_h1_status(stream, "400 Bad Request");
            }
        } else if name.eq_ignore_ascii_case(b"content-type") {
            if content_type.replace(Media::of(value)).is_some() {
                return write_h1_status(stream, "400 Bad Request");
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            transfer_encoding = true;
        }
    }

    if transfer_encoding || !host_seen {
        return write_h1_status(stream, "400 Bad Request");
    }
    if let Some((web, _)) = web {
        if !serves_dns(method, target, content_type, expected_path, ohttp) {
            *web = Some(buf);
            return Ok(());
        }
    }

    let path_only = target.split(|&b| b == b'?').next().unwrap_or(b"");
    let is_configs = method == b"GET" && path_only == ODOH_CONFIGS_PATH.as_bytes();
    let client_id = match_doh_path(path_only, expected_path);
    if client_id.is_none()
        && !is_configs
        && path_only != OHTTP_GATEWAY_PATH.as_bytes()
        && !ohttp.is_some_and(|ohttp| ohttp.relays(path_only))
    {
        return write_h1_status(stream, "404 Not Found");
    }

    let query: Option<Vec<u8>> = if method == b"POST" {
        if !matches!(
            content_type,
            Some(Media::Dns | Media::Oblivious | Media::OhttpRequest)
        ) {
            return write_h1_status(stream, "415 Unsupported Media Type");
        }
        let Some(content_length) = content_length else {
            return write_h1_status(stream, "411 Length Required");
        };
        if content_length > MAX_H1_BODY {
            return write_h1_status(stream, "413 Payload Too Large");
        }
        let body_start = header_end + 4;
        let mut body = buf[body_start.min(buf.len())..].to_vec();
        if body.len() > content_length {
            return write_h1_status(stream, "400 Bad Request");
        }
        while body.len() < content_length {
            let remaining = content_length - body.len();
            let read_len = remaining.min(tmp.len());
            let n = stream.read(&mut tmp[..read_len]).map_err(|_| H2Error::Io)?;
            if n == 0 {
                return write_h1_status(stream, "400 Bad Request");
            }
            body.extend_from_slice(&tmp[..n]);
        }
        Some(body)
    } else if method == b"GET" {
        if content_length.is_some_and(|length| length != 0) || buf.len() != header_end + 4 {
            return write_h1_status(stream, "400 Bad Request");
        }
        get_dns_param(target)
    } else {
        return write_h1_status(stream, "405 Method Not Allowed");
    };

    let body_of = |kind| {
        query
            .as_deref()
            .filter(|_| method == b"POST" && content_type == Some(kind))
    };
    match route_ohttp(method, target, body_of(Media::OhttpRequest), ohttp) {
        Route::Doh => {}
        Route::Respond(response) => return write_h1_app_response(stream, response),
        Route::Drop => return Ok(()),
    }
    match route_oblivious(
        method,
        target,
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

#[cfg(test)]
mod tests;
