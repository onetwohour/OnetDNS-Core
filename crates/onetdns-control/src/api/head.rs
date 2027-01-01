use super::websocket::Handshake;
use crate::api::halt::{bad_request, Halt};

/// Any other gets 501, as RFC 9110 asks.
const METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

#[derive(Default)]
pub(super) struct Head {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) host: Option<String>,
    pub(super) origin: Option<String>,
    pub(super) forwarded_for: String,
    pub(super) content_length: Option<usize>,
    pub(super) content_type: Option<String>,
    pub(super) transfer_encoding: bool,
    pub(super) authorization: Option<String>,
    pub(super) cookie: String,
    pub(super) csrf: Option<String>,
    pub(super) respond_async: bool,
    pub(super) if_match: Option<String>,
    pub(super) create_only: bool,
    /// The dashboard marks the requests it makes on its own.
    pub(super) background: bool,
    pub(super) websocket: Handshake,
}

impl Head {
    pub(super) fn parse(text: &[u8]) -> Result<Self, Halt> {
        let Ok(text) = std::str::from_utf8(text) else {
            return bad_request("HTTP head is not UTF-8");
        };
        let mut lines = text.split_inclusive('\n');
        let Some(request_line) = lines.next().and_then(http_line) else {
            return bad_request("HTTP request line must end with CRLF");
        };
        let mut parts = request_line.split(' ');
        let mut part = || parts.next().unwrap_or_default();
        let (method, target, version) = (part(), part(), part());
        if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
            return bad_request("Malformed HTTP request line");
        }
        let mut head = Self {
            method: method.to_string(),
            target: target.to_string(),
            ..Self::default()
        };
        head.check_request_line()?;
        for line in lines {
            let Some(field) = http_line(line) else {
                return bad_request("HTTP header line must end with CRLF");
            };
            if field.is_empty() {
                if head.host.is_none() {
                    return bad_request("Missing Host header");
                }
                return Ok(head);
            }
            if field.starts_with([' ', '\t']) {
                return bad_request("Folded HTTP headers are not allowed");
            }
            let Some((name, value)) = field.split_once(':') else {
                return bad_request("Malformed HTTP header");
            };
            if !http_token(name) || !http_field_value(value) {
                return bad_request("HTTP header name or value contains a disallowed character");
            }
            head.read_field(name, value.trim_matches([' ', '\t']))?;
        }
        bad_request("HTTP headers were not fully received")
    }

    /// The HTTP/2 server has checked the lines, so a `host` is the same as the authority.
    pub(super) fn of_http2<'h>(
        lines: impl Iterator<Item = (&'h [u8], &'h [u8])>,
    ) -> Result<Self, Halt> {
        let mut head = Self::default();
        for (name, value) in lines {
            let text = std::str::from_utf8(name).and_then(|name| {
                let value = std::str::from_utf8(value)?;
                Ok((name, value))
            });
            let Ok((name, value)) = text else {
                return bad_request("HTTP head is not UTF-8");
            };
            match name {
                ":method" => head.method = value.to_string(),
                ":path" => head.target = value.to_string(),
                ":authority" => head.host = Some(value.to_string()),
                ":scheme" | "host" => {}
                _ => head.read_field(name, value)?,
            }
        }
        head.check_request_line()?;
        Ok(head)
    }

    fn check_request_line(&self) -> Result<(), Halt> {
        let printable = |byte: u8| byte.is_ascii_graphic() && byte != b'#';
        if !http_token(&self.method)
            || !self.target.starts_with('/')
            || !self.target.bytes().all(printable)
        {
            return bad_request("Malformed HTTP request line");
        }
        if !METHODS.contains(&self.method.as_str()) {
            return Err(Halt::Refused(
                "501 Not Implemented",
                "Unsupported HTTP method",
            ));
        }
        Ok(())
    }

    pub(super) fn path(&self) -> &str {
        self.target
            .split_once('?')
            .map_or(self.target.as_str(), |(path, _)| path)
    }

    pub(super) fn authorization(&self) -> &str {
        self.authorization.as_deref().unwrap_or("")
    }

    pub(super) fn bearer(&self) -> &str {
        self.authorization().strip_prefix("Bearer ").unwrap_or("")
    }

    pub(super) fn mutates(&self) -> bool {
        !matches!(self.method.as_str(), "GET" | "HEAD" | "OPTIONS")
    }

    pub(super) fn keeps_body(&self, signed_in: bool) -> bool {
        if signed_in {
            self.mutates()
        } else {
            self.opens_session()
        }
    }

    pub(super) fn opens_session(&self) -> bool {
        self.method == "POST" && matches!(self.path(), "/v1/setup" | "/v1/login")
    }

    fn read_field(&mut self, name: &str, value: &str) -> Result<(), Halt> {
        let is = |field: &str| name.eq_ignore_ascii_case(field);
        if is("content-length") {
            if self.content_length.is_some() {
                return bad_request("Content-Length header sent more than once");
            }
            match value.parse() {
                Ok(length) if value.bytes().all(|byte| byte.is_ascii_digit()) => {
                    self.content_length = Some(length);
                }
                _ => return bad_request("Invalid Content-Length header"),
            }
        } else if is("content-type") {
            let content_type = value.to_ascii_lowercase();
            once(
                &mut self.content_type,
                content_type,
                "Content-Type header sent more than once",
            )?;
        } else if is("transfer-encoding") {
            self.transfer_encoding = true;
        } else if is("host") {
            once(&mut self.host, value, "Host header sent more than once")?;
        } else if is("origin") {
            once(&mut self.origin, value, "Origin header sent more than once")?;
        } else if is("x-forwarded-for") {
            append_list(&mut self.forwarded_for, value);
        } else if is("prefer") {
            self.respond_async |= prefers_respond_async(value);
        } else if is("if-match") {
            once(
                &mut self.if_match,
                value,
                "If-Match header sent more than once",
            )?;
        } else if is("if-none-match") {
            self.create_only |= value == "*";
        } else if is("authorization") {
            once(
                &mut self.authorization,
                value,
                "Authorization header sent more than once",
            )?;
        } else if is("cookie") {
            append_cookie_header(&mut self.cookie, value);
        } else if is("x-onetdns-csrf") {
            once(&mut self.csrf, value, "CSRF header sent more than once")?;
        } else if is("x-onetdns-background") {
            self.background = value == "1";
        } else if is("upgrade") {
            self.websocket.upgrade = value.to_string();
        } else if is("connection") {
            self.websocket.connection = value.to_string();
        } else if is("sec-websocket-key") {
            self.websocket.key = value.to_string();
        } else if is("sec-websocket-version") {
            self.websocket.version = value.to_string();
        } else if is("sec-websocket-protocol") {
            append_list(&mut self.websocket.protocols, value);
        }
        Ok(())
    }
}

fn once(
    field: &mut Option<String>,
    value: impl Into<String>,
    repeated: &'static str,
) -> Result<(), Halt> {
    if field.is_some() {
        return bad_request(repeated);
    }
    *field = Some(value.into());
    Ok(())
}

fn append_list(list: &mut String, value: &str) {
    if !list.is_empty() {
        list.push(',');
    }
    list.push_str(value);
}

fn append_cookie_header(cookie: &mut String, value: &str) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    if !cookie.is_empty() {
        cookie.push_str("; ");
    }
    cookie.push_str(value);
}

pub(super) fn session_cookies<'a>(
    cookie: &'a str,
    key: &'a str,
) -> impl Iterator<Item = &'a str> + Clone {
    cookie.split(';').filter_map(move |part| {
        let (name, value) = part.split_once('=')?;
        let value = value.trim();
        (name.trim() == key && !value.is_empty()).then_some(value)
    })
}

/// RFC 7240.
fn prefers_respond_async(value: &str) -> bool {
    value.split(',').any(|preference| {
        preference
            .split(';')
            .next()
            .is_some_and(|token| token.trim().eq_ignore_ascii_case("respond-async"))
    })
}

fn http_line(value: &str) -> Option<&str> {
    let value = value.strip_suffix("\r\n")?;
    (!value.bytes().any(|byte| matches!(byte, b'\r' | b'\n'))).then_some(value)
}

fn http_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// A line break in a value would smuggle in a header.
fn http_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (byte >= b' ' && byte != 0x7f))
}

#[cfg(test)]
#[path = "../../tests/unit/api/head.rs"]
mod tests;
