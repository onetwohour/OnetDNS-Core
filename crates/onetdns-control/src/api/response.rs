use std::borrow::Cow;
use std::io::Write;

use onetdns_core::memory::Body;
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

const SECURITY_FIELDS: [(&str, &str); 6] = [
    ("cache-control", "no-store"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    (
        "permissions-policy",
        "camera=(), microphone=(), geolocation=()",
    ),
    ("x-frame-options", "DENY"),
    (
        "content-security-policy",
        "default-src 'self'; script-src 'self' 'unsafe-eval'; \
         style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; \
         object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    ),
];

/// Browsers may otherwise read text as ISO-8859-1.
fn with_charset(ctype: &'static str) -> Cow<'static, str> {
    let named = ctype
        .as_bytes()
        .windows(8)
        .any(|word| word.eq_ignore_ascii_case(b"charset="));
    if ctype.starts_with("text/") && !named {
        Cow::Owned(format!("{ctype}; charset=utf-8"))
    } else {
        Cow::Borrowed(ctype)
    }
}

pub type Field = (Cow<'static, str>, Cow<'static, str>);

pub struct Response {
    status: &'static str,
    fields: Vec<Field>,
    body: Body<'static>,
    sent: Option<usize>,
}

impl Response {
    pub(super) fn new(status: &'static str, ctype: &'static str, body: Body<'static>) -> Self {
        let retry = status.starts_with("503").then_some(("retry-after", "1"));
        let fields = SECURITY_FIELDS.into_iter().chain(retry);
        let mut response = Self {
            status,
            fields: vec![(Cow::Borrowed("content-type"), with_charset(ctype))],
            body,
            sent: None,
        };
        for (name, value) in fields {
            response = response.with(name, value);
        }
        response
    }

    pub(super) fn text(status: &'static str, reason: &'static str) -> Self {
        Self::new(status, "text/plain", Body::Fixed(reason.as_bytes()))
    }

    pub(super) fn with(mut self, name: &'static str, value: impl Into<Cow<'static, str>>) -> Self {
        self.fields.push((Cow::Borrowed(name), value.into()));
        self
    }

    pub fn into_parts(self) -> (&'static str, Vec<Field>, Body<'static>) {
        let code = self
            .status
            .split_once(' ')
            .map_or(self.status, |(code, _)| code);
        (code, self.fields, self.body)
    }

    pub(super) fn unpaid(&self) -> usize {
        self.body.unpaid()
    }

    /// At most what a client has the time of one message to take. False after the last of it.
    pub(super) fn write(&mut self, out: &mut Vec<u8>) -> bool {
        let start = out.len();
        let sent = self.sent.unwrap_or_else(|| {
            self.write_head(out);
            0
        });
        let rest = &self.body[sent..];
        let room = MAX_DNS_WIRE_LEN.saturating_sub(out.len() - start);
        let piece = rest.len().min(room);
        out.extend_from_slice(&rest[..piece]);
        self.sent = Some(sent + piece);
        piece < rest.len()
    }

    fn write_head(&self, out: &mut Vec<u8>) {
        let _ = write!(out, "HTTP/1.1 {}\r\n", self.status);
        for (name, value) in &self.fields {
            let _ = write!(out, "{name}: {value}\r\n");
        }
        let length = self.body.len();
        let _ = write!(out, "content-length: {length}\r\nconnection: close\r\n\r\n");
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/response.rs"]
mod tests;
