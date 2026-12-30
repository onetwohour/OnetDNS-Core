//! HTTP/1.1 connections: the fallback for clients without h2, and the first request on a shared
//! listener. Each connection takes one request.

use std::time::{Duration, Instant};

use super::site::{ask, path_of, Need, Pace, Reply, Site};
use super::target::match_doh_path;
use super::web::serves_dns;
use super::{
    doh_budget, field_pairs, find_sub, AppResponse, DohCacheControl, Media, StackStr,
    ALLOWED_METHODS, ODOH_CONFIGS_PATH, OHTTP_GATEWAY_PATH, STATUS_BAD_REQUEST,
    STATUS_CONTENT_TOO_LARGE, STATUS_METHOD_NOT_ALLOWED, STATUS_UNSUPPORTED_MEDIA_TYPE,
};

pub struct H1 {
    pace: Pace,
    /// How much input has been counted, and how much of it cannot hold the end of the head.
    seen: usize,
    searched: usize,
    /// How long the request is, once its head has been read.
    whole: usize,
    /// Whether the answer still to come is a DNS message.
    dns: bool,
}

impl H1 {
    /// `patience` is the time to send the largest DNS message in.
    pub fn new(patience: Duration) -> Self {
        Self {
            pace: Pace::new(patience),
            seen: 0,
            searched: 0,
            whole: 0,
            dns: false,
        }
    }

    /// When the request that has begun to arrive must be whole.
    pub fn deadline(&self) -> Option<Instant> {
        self.pace.by()
    }

    /// Uses none of `input` until it ends, so each call has all there is.
    pub fn receive(
        &mut self,
        input: &[u8],
        site: &mut impl Site,
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Need {
        match self.read(input, site, out) {
            Ok(Need::Input) if input.is_empty() => Need::Input,
            Ok(Need::Input) => {
                self.pace.moved(input.len() - self.seen, now);
                self.seen = input.len();
                Need::Input
            }
            Ok(need) => {
                self.pace.rest();
                need
            }
            Err(status) => {
                self.pace.rest();
                write_status(out, status);
                Need::End
            }
        }
    }

    /// The answer to the request, which the site said would come later.
    pub fn answer(&mut self, wire: &[u8], max_age: fn(&[u8]) -> u32, out: &mut Vec<u8>) {
        if self.dns {
            write_dns(out, wire, max_age(wire));
        } else {
            out.extend_from_slice(wire);
        }
    }

    /// Only Content-Length bodies are accepted, not chunked. An encoding the front end reads
    /// differently is a request smuggling path, so unsupported encodings are refused.
    fn read(
        &mut self,
        input: &[u8],
        site: &mut impl Site,
        out: &mut Vec<u8>,
    ) -> Result<Need, &'static str> {
        const END: &[u8] = b"\r\n\r\n";
        if input.len() < self.whole {
            return Ok(Need::Input);
        }
        let end = find_sub(&input[self.searched..], END).map(|at| self.searched + at);
        let limit = site
            .web()
            .map_or_else(|| doh_budget().limit(), |web| web.requests().limit());
        if end.map_or(input.len(), |end| end + END.len()) > limit {
            return Err("431");
        }
        let Some(end) = end else {
            // The end may straddle the next read.
            self.searched = input.len().saturating_sub(END.len() - 1);
            return Ok(Need::Input);
        };
        self.searched = end;
        let (head, received) = (&input[..self.searched], &input[self.searched + END.len()..]);
        let head = H1Head::parse(head).ok_or(STATUS_BAD_REQUEST)?;
        let relays = |path: &[u8]| site.relays(path);
        let (path, doh_path) = (path_of(head.target), site.doh_path());
        let (method, target, media) = (head.method, head.target, head.content_type);
        if site.web().is_some() && !serves_dns(method, target, media, doh_path, relays) {
            return Ok(Need::Leave);
        }
        if match_doh_path(path, doh_path).is_none()
            && !(method == b"GET" && path == ODOH_CONFIGS_PATH.as_bytes())
            && path != OHTTP_GATEWAY_PATH.as_bytes()
            && !site.relays(path)
        {
            return Err("404");
        }
        match method {
            b"POST" => {
                let length = head.post_body_length()?;
                if received.len() > length {
                    return Err(STATUS_BAD_REQUEST);
                }
                self.whole = self.searched + END.len() + length;
                if received.len() < length {
                    return Ok(Need::Input);
                }
            }
            b"GET" if head.content_length.is_none_or(|length| length == 0) => {
                if !received.is_empty() {
                    return Err(STATUS_BAD_REQUEST);
                }
            }
            b"GET" => return Err(STATUS_BAD_REQUEST),
            _ => return Err(STATUS_METHOD_NOT_ALLOWED),
        }
        match ask(site, 0, method, target, media, received) {
            Reply::Dns { wire, max_age } => write_dns(out, wire, max_age),
            Reply::Status(status) => return Err(status),
            Reply::Http(response) => out.extend_from_slice(&response),
            Reply::LaterDns => self.dns = true,
            Reply::Full => return Ok(Need::Room),
            Reply::LaterHttp | Reply::Silent => {}
        }
        Ok(Need::End)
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
        if length > media.max_body().unwrap_or_else(|| doh_budget().limit()) {
            return Err(STATUS_CONTENT_TOO_LARGE);
        }
        Ok(length)
    }
}

fn write_dns(out: &mut Vec<u8>, wire: &[u8], max_age: u32) {
    let cache_control = DohCacheControl(max_age).value();
    let fields = [
        ("Content-Type", "application/dns-message"),
        ("Cache-Control", cache_control.as_str()),
    ];
    write_response(out, "200", fields.into_iter(), wire);
}

/// Every HTTP/1.1 response here closes the connection, so `Reset` leaves nothing to write.
pub(super) fn write_app_response(out: &mut Vec<u8>, response: AppResponse<'_>) {
    match response {
        AppResponse::Status(status) => write_status(out, status),
        AppResponse::Dns { wire, max_age } => write_dns(out, wire, max_age),
        AppResponse::Http(reply) => {
            write_response(out, &reply.status, field_pairs(&reply.fields), &reply.body);
        }
        AppResponse::Reset => {}
    }
}

fn write_status(out: &mut Vec<u8>, status: &str) {
    // A 405 must list the accepted methods, or the client cannot know what to retry with.
    let allow = (status == STATUS_METHOD_NOT_ALLOWED).then_some(("Allow", ALLOWED_METHODS));
    write_response(out, status, allow.into_iter(), &[]);
}

fn write_response<'f>(
    out: &mut Vec<u8>,
    status: &str,
    fields: impl Iterator<Item = (&'f str, &'f str)> + Clone,
    body: &[u8],
) {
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
    out.reserve(head + body.len());
    for part in ["HTTP/1.1 ", status, " ", reason, "\r\n"] {
        out.extend_from_slice(part.as_bytes());
    }
    let mut put = |(name, value): (&str, &str)| {
        for part in [name, ": ", value, "\r\n"] {
            out.extend_from_slice(part.as_bytes());
        }
    };
    fields.for_each(&mut put);
    last.into_iter().for_each(put);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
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
