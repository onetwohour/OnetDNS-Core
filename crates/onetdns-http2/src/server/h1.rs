use std::time::Instant;

use onetdns_core::memory::Holder;
use onetdns_core::pace::Pace;

use super::headers::Content;
use super::site::{ask, is_for_web, Need, Reply, Site};
use super::target::{match_doh_path, path_of};
use super::{
    field_pairs, find_sub, AppResponse, DohCacheControl, Media, StackStr, ALLOWED_METHODS,
    ODOH_CONFIGS_PATH, OHTTP_GATEWAY_PATH, STATUS_BAD_REQUEST, STATUS_METHOD_NOT_ALLOWED,
};

pub struct H1<E> {
    pace: Pace,
    seen: usize,
    searched: usize,
    whole: usize,
    asked: Option<E>,
}

impl<E> Default for H1<E> {
    fn default() -> Self {
        Self {
            pace: Pace::default(),
            seen: 0,
            searched: 0,
            whole: 0,
            asked: None,
        }
    }
}

impl<E> H1<E> {
    pub fn deadline(&self) -> Option<Instant> {
        self.pace.by()
    }

    pub fn receive(
        &mut self,
        input: &[u8],
        site: &mut impl Site<Envelope = E>,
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

    pub fn answer<'w>(&mut self, seal: impl FnOnce(E) -> AppResponse<'w>, out: &mut Vec<u8>) {
        if let Some(envelope) = self.asked.take() {
            write_app_response(out, seal(envelope));
        }
    }

    /// No chunked bodies: an encoding a front end reads otherwise smuggles requests.
    fn read(
        &mut self,
        input: &[u8],
        site: &mut impl Site<Envelope = E>,
        out: &mut Vec<u8>,
    ) -> Result<Need, &'static str> {
        const END: &[u8] = b"\r\n\r\n";
        if input.len() < self.whole {
            return Ok(Need::Input);
        }
        let end = find_sub(&input[self.searched..], END).map(|at| self.searched + at);
        let limit = site
            .web()
            .map_or_else(|| Holder::DohRequests.bytes(), |web| web.requests().limit());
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
        let (method, target, media) = (head.method, head.target, head.content_type);
        if is_for_web(site, method, target, media) {
            return Ok(Need::Web);
        }
        let path = path_of(target);
        if match_doh_path(target, site.doh_path()).is_none()
            && !(method == b"GET" && path == ODOH_CONFIGS_PATH.as_bytes())
            && path != OHTTP_GATEWAY_PATH.as_bytes()
            && !site.relays(path)
        {
            return Err("404");
        }
        let content = Content::of(method, media, head.content_length)?;
        let length = content.declared().ok_or("411")?;
        content.check(received.len(), false)?;
        if received.len() < length {
            self.whole = self.searched + END.len() + length;
            return Ok(Need::Input);
        }
        match ask(site, 0, target, content.media, received) {
            Reply::Now(response) => write_app_response(out, response),
            Reply::Later(envelope) => self.asked = Some(envelope),
            Reply::Full => return Ok(Need::Room),
            Reply::Silent => {}
        }
        Ok(Need::End)
    }
}

struct H1Head<'a> {
    method: &'a [u8],
    target: &'a [u8],
    content_length: Option<usize>,
    content_type: Option<Media>,
}

impl<'a> H1Head<'a> {
    /// None for a head a front end could read another way.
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
}

fn write_dns(out: &mut Vec<u8>, wire: &[u8], max_age: u32) {
    let cache_control = DohCacheControl(max_age).value();
    let fields = [
        ("Content-Type", "application/dns-message"),
        ("Cache-Control", cache_control.as_str()),
    ];
    write_response(out, "200", fields.into_iter(), wire);
}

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
    // RFC 9110: a 405 lists the accepted methods.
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

/// Clients read only the code.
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
