use std::borrow::Cow;
use std::io::Write;
use std::net::SocketAddr;

use onetdns_core::json;
use onetdns_core::memory::{Body, Buffer, Share};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use super::admission::Incoming;
use super::caller::Caller;
use super::failures::record_control_error;
use super::head::{session_cookies, Head};
use super::live::{subscribe, Subscriber};
use super::login::{handle_auth, handle_login, handle_logout, handle_setup};
use super::route::{
    is_state_changing_request, refuse_unlisted_field, route, unauthenticated, Answer,
};
use super::AppState;

pub(super) const SESSION_COOKIE: &str = "onetdns_session";

/// Browsers take a `__Host-` cookie only without Domain, so no subdomain can overwrite it.
pub(super) const SECURE_SESSION_COOKIE: &str = "__Host-onetdns_session";

#[derive(Clone, Copy)]
pub(super) struct ConnInfo {
    pub(super) peer: SocketAddr,
    pub(super) local_port: u16,
    pub(super) https: bool,
}

pub(super) enum Outcome {
    Response(Response),
    Dashboard(Subscriber),
}

pub(super) fn answer(request: Incoming, st: &AppState) -> Outcome {
    serve(request, st).unwrap_or_else(|halt| Outcome::Response(halt.response()))
}

pub(super) enum Halt {
    Refused(&'static str, &'static str),
    Overloaded,
}

impl Halt {
    fn parts(self) -> (&'static str, &'static str) {
        match self {
            Self::Refused(status, reason) => (status, reason),
            Self::Overloaded => (
                "503 Service Unavailable",
                "Management request buffer limit reached",
            ),
        }
    }

    pub(super) fn response(self) -> Response {
        let (status, reason) = self.parts();
        Response::text(status, reason)
    }
}

impl From<Halt> for Answer {
    fn from(halt: Halt) -> Self {
        let (status, reason) = halt.parts();
        Self::text(status, reason)
    }
}

pub(super) fn overloaded(peer: Option<SocketAddr>) -> Halt {
    record_control_error(
        "request_budget",
        peer,
        "Management requests hold all the memory they may use",
    );
    Halt::Overloaded
}

pub(super) fn too_large(peer: Option<SocketAddr>, bytes: usize) -> Halt {
    record_control_error("body_too_large", peer, bytes);
    Halt::Refused("413 Payload Too Large", "Request body is too large")
}

pub(super) fn bad_request<T>(reason: &'static str) -> Result<T, Halt> {
    Err(Halt::Refused("400 Bad Request", reason))
}

fn serve(request: Incoming, st: &AppState) -> Result<Outcome, Halt> {
    if request.missing() > 0 {
        return bad_request("HTTP request body was not fully received");
    }
    let Incoming {
        head,
        caller,
        session,
        signed_in,
        fields,
        body,
        ..
    } = request;
    let (body, paid) = read_body(&head, body, caller.peer, st)?;
    let (method, path) = (head.method.as_str(), head.path());
    let auth = head.authorization();
    // Before any session, so `route` never sees these bodies.
    if head.opens_session() {
        if let Some((status, ctype, text)) = refuse_unlisted_field(method, path, &body) {
            let response = Response::new(status, ctype, Body::Owned(text.into_bytes()));
            return Ok(Outcome::Response(response));
        }
    }
    let response = match (method, path) {
        ("POST", "/v1/setup") => handle_setup(&body, &caller, st),
        ("POST", "/v1/login") => handle_login(&body, &caller, st),
        ("POST", "/v1/logout") => {
            let sessions = session_cookies(&head.cookie, caller.session_cookie());
            handle_logout(sessions, &caller, st)
        }
        ("GET", "/v1/auth") => handle_auth(auth, &session, &caller, st),
        ("GET", "/v1/dashboard/ws") => {
            paid.resize(paid.held(), fields);
            return Ok(subscribe(
                auth,
                &session,
                &head.websocket,
                &caller,
                paid,
                st,
            ));
        }
        _ if head.mutates() && !signed_in => {
            let refused = unauthenticated(method, path, head.bearer(), &session, &caller, st);
            Response::new(refused.status, refused.ctype, refused.body)
        }
        _ => {
            let mut answer = route(method, &head.target, auth, &session, &body, &caller, st);
            drop(body);
            paid.resize(paid.held(), fields);
            if signed_in {
                pay_for(&mut answer.body, method, path, caller.peer, st)?;
            }
            let response = Response::new(answer.status, answer.ctype, answer.body);
            match answer.etag {
                Some(tag) => response.with("etag", format!("\"{tag}\"")),
                None => response,
            }
        }
    };
    Ok(Outcome::Response(response))
}

fn read_body(
    head: &Head,
    body: Buffer,
    peer: Option<SocketAddr>,
    st: &AppState,
) -> Result<(String, Share), Halt> {
    let given = !body.is_empty();
    if given && !content_type_allowed(&head.method, head.path(), head.content_type.as_deref()) {
        record_control_error(
            "content_type",
            peer,
            "Content-Type is missing or unsupported",
        );
        return Err(Halt::Refused(
            "415 Unsupported Media Type",
            "Content-Type header is missing or unsupported",
        ));
    }
    let (bytes, paid) = body.into_parts();
    let length = bytes.len();
    let text =
        String::from_utf8(bytes).or_else(|_| bad_request("Request body must be valid UTF-8"))?;
    let parse = match media_type(head.content_type.as_deref()) {
        _ if !given => 0,
        "application/json" => json::memory_bound(&text),
        _ if takes_config_fragment(head.path()) => (st.controls.config_parse_memory)(&text),
        _ => 0,
    };
    if !paid.resize(0, parse) {
        return Err(
            if paid.held().saturating_add(parse) > paid.budget().limit() {
                too_large(peer, length)
            } else {
                overloaded(peer)
            },
        );
    }
    Ok((text, paid))
}

/// Unpaid, a read is refused, but a change still goes out.
fn pay_for(
    body: &mut Body,
    method: &str,
    path: &str,
    peer: Option<SocketAddr>,
    st: &AppState,
) -> Result<(), Halt> {
    match body.pay(&st.requests) {
        Err(bytes) if !is_state_changing_request(method, path) => {
            Err(unpayable(bytes, st.requests.limit(), peer))
        }
        _ => Ok(()),
    }
}

pub(super) fn unpayable(bytes: usize, limit: usize, peer: Option<SocketAddr>) -> Halt {
    if bytes <= limit {
        return overloaded(peer);
    }
    record_control_error("response_too_large", peer, bytes);
    Halt::Refused("500 Internal Server Error", "Response is too large to send")
}

fn media_type(value: Option<&str>) -> &str {
    value
        .and_then(|raw| raw.split(';').next())
        .unwrap_or("")
        .trim()
}

/// The CSRF defense: refuses what a browser can send without a preflight.
fn content_type_allowed(method: &str, path: &str, value: Option<&str>) -> bool {
    if matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return true;
    }
    if value.is_none() {
        return false;
    }
    let media_type = media_type(value);
    if path.starts_with("/v1/zones/") {
        if path.ends_with("/records") {
            return match method {
                "POST" | "PUT" => {
                    matches!(media_type, "text/plain" | "application/dns-zone")
                }
                "DELETE" => media_type == "application/json",
                _ => false,
            };
        }
        return matches!(method, "POST" | "PUT")
            && matches!(media_type, "text/plain" | "application/dns-zone");
    }
    if path == "/v1/restore" || path == "/v1/config/set" {
        return media_type == "application/json";
    }
    if takes_config_fragment(path) {
        return matches!(media_type, "text/plain" | "application/toml");
    }
    media_type == "application/json"
}

fn takes_config_fragment(path: &str) -> bool {
    matches!(
        path,
        "/v1/config/validate" | "/v1/config/diff" | "/v1/config/apply"
    )
}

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

/// Some browsers do not store a Secure cookie over plain loopback HTTP.
pub(super) fn session_cookie(caller: &Caller, token: &str, max_age: u64) -> String {
    let secure = if caller.public() { " Secure;" } else { "" };
    format!(
        "{}={token};{secure} HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}",
        caller.session_cookie()
    )
}

#[cfg(test)]
#[path = "../../tests/unit/api/http.rs"]
mod tests;
