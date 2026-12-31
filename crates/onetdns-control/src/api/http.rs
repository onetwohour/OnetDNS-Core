use std::borrow::Cow;
use std::io::Write;
use std::net::SocketAddr;

use onetdns_core::json;
use onetdns_core::memory::{Buffer, Share};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;

use super::auth::Auth;
use super::caller::{control_caller, Caller, HostRejection};
use super::controls::FilterApply;
use super::failures::record_control_error;
use super::live::{subscribe, Subscriber};
use super::login::{handle_auth, handle_login, handle_logout, handle_setup};
use super::precondition::IfMatch;
use super::route::{is_state_changing_request, refuse_unlisted_field, route};
use super::websocket::Handshake;
use super::AppState;

/// Any other gets 501, as RFC 9110 asks.
const METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

pub(super) const SESSION_COOKIE: &str = "onetdns_session";

/// Browsers take a `__Host-` cookie only without Domain, so no subdomain can overwrite it.
pub(super) const SECURE_SESSION_COOKIE: &str = "__Host-onetdns_session";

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

/// RFC 7240.
fn prefers_respond_async(value: &str) -> bool {
    value.split(',').any(|preference| {
        preference
            .split(';')
            .next()
            .is_some_and(|token| token.trim().eq_ignore_ascii_case("respond-async"))
    })
}

/// `received` holds the whole request.
pub(super) fn answer(received: Buffer, conn: ConnInfo, st: &AppState) -> Outcome {
    parse_and_serve(received, conn, st).unwrap_or_else(|halt| Outcome::Response(halt.response()))
}

fn parse_and_serve(received: Buffer, conn: ConnInfo, st: &AppState) -> Result<Outcome, Halt> {
    let peer = Some(conn.peer);
    let (head, head_len) = read_head(&received, st.requests.limit(), peer)?;
    // The CA sends the domain as Host. The values are public, so rebinding gains nothing.
    if head.method == "GET" && head.path().starts_with("/.well-known/acme-challenge/") {
        let caller = Caller::direct(peer);
        let answer = route(&head.method, head.path(), "", "", "", &caller, st);
        let response = Response::new(answer.status, answer.ctype, "", answer.body);
        return Ok(Outcome::Response(response));
    }
    accept(&head, received, head_len, conn, st)?.serve(st)
}

pub(super) enum Halt {
    Refused(&'static str, &'static str),
    Overloaded,
}

impl Halt {
    pub(super) fn response(self) -> Response {
        match self {
            Self::Refused(status, reason) => {
                Response::new(status, "text/plain", "", reason.as_bytes())
            }
            Self::Overloaded => Response::new(
                "503 Service Unavailable",
                "text/plain",
                "",
                b"Management request buffer limit reached".as_slice(),
            ),
        }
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

fn bad_request<T>(reason: &'static str) -> Result<T, Halt> {
    Err(Halt::Refused("400 Bad Request", reason))
}

#[derive(Default)]
struct Head {
    method: String,
    target: String,
    host: Option<String>,
    origin: Option<String>,
    forwarded_for: String,
    content_length: Option<usize>,
    content_type: Option<String>,
    transfer_encoding: bool,
    authorization: Option<String>,
    cookie: String,
    csrf: Option<String>,
    respond_async: bool,
    if_match: Option<String>,
    create_only: bool,
    /// The dashboard marks the requests it makes on its own.
    background: bool,
    websocket: Handshake,
}

impl Head {
    fn path(&self) -> &str {
        self.target
            .split_once('?')
            .map_or(self.target.as_str(), |(path, _)| path)
    }

    fn authorization(&self) -> &str {
        self.authorization.as_deref().unwrap_or("")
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

fn read_head(
    received: &Buffer,
    limit: usize,
    peer: Option<SocketAddr>,
) -> Result<(Head, usize), Halt> {
    let len = received
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map_or(received.len(), |at| at + 4);
    let paid = received.share();
    if !paid.resize(0, head_fields(len)) {
        return Err(if paid.held().saturating_add(head_fields(len)) > limit {
            head_too_large(peer, len)
        } else {
            overloaded(peer)
        });
    }
    let Ok(text) = std::str::from_utf8(&received[..len]) else {
        return bad_request("HTTP head is not UTF-8");
    };
    Ok((parse_head(text)?, len))
}

/// Joining a list field at most doubles it.
fn head_fields(len: usize) -> usize {
    2 * len
}

fn head_too_large(peer: Option<SocketAddr>, bytes: usize) -> Halt {
    record_control_error("head_too_large", peer, bytes);
    Halt::Refused(
        "431 Request Header Fields Too Large",
        "Request head is too large",
    )
}

fn parse_head(text: &str) -> Result<Head, Halt> {
    let mut lines = text.split_inclusive('\n');
    let Some(request_line) = lines.next().and_then(http_line) else {
        return bad_request("HTTP request line must end with CRLF");
    };
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if !http_token(method)
        || !target.starts_with('/')
        || !target
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#')
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
    {
        return bad_request("Malformed HTTP request line");
    }
    if !METHODS.contains(&method) {
        return Err(Halt::Refused(
            "501 Not Implemented",
            "Unsupported HTTP method",
        ));
    }
    let mut head = Head {
        method: method.to_string(),
        target: target.to_string(),
        ..Head::default()
    };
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

struct Request<'a> {
    head: &'a Head,
    caller: Caller,
    session: &'a str,
    body: String,
    paid: Share,
    head_len: usize,
}

fn accept<'a>(
    head: &'a Head,
    received: Buffer,
    head_len: usize,
    conn: ConnInfo,
    st: &AppState,
) -> Result<Request<'a>, Halt> {
    let peer = Some(conn.peer);
    let mut caller = control_caller(
        &st.proxy.load(),
        peer,
        conn.local_port,
        head.host.as_deref().unwrap_or_default(),
        head.origin.as_deref(),
        &head.forwarded_for,
        conn.https,
    )
    .map_err(|rejection| host_refusal(rejection, peer))?;
    if head.respond_async {
        caller.filter_apply = FilterApply::Background;
    }
    if let Some(field) = &head.if_match {
        let Some(condition) = IfMatch::parse(field) else {
            return bad_request("Malformed If-Match header");
        };
        caller.if_match = Some(condition);
    }
    caller.create_only = head.create_only;
    if head.transfer_encoding {
        return bad_request("Transfer-Encoding requests are not supported");
    }
    let length = head.content_length.unwrap_or(0);
    if head_len.saturating_add(length) > st.requests.limit() {
        return Err(too_large(peer, length));
    }
    let session = select_session_cookie(
        session_cookies(&head.cookie, caller.session_cookie()),
        &st.auth,
    );
    let bearer = head.authorization().strip_prefix("Bearer ").unwrap_or("");
    let mutating = !matches!(head.method.as_str(), "GET" | "HEAD" | "OPTIONS");
    if mutating
        && head.path() != "/v1/login"
        && !session.is_empty()
        && bearer.is_empty()
        && head.csrf.as_deref() != Some("1")
    {
        record_control_error(
            "csrf_check",
            peer,
            "Cookie-authenticated write request has no CSRF token",
        );
        return Err(Halt::Refused("403 Forbidden", "CSRF check failed"));
    }
    // Counted as activity, these would keep an unattended screen signed in.
    if bearer.is_empty() && !head.background && head.path() != "/v1/dashboard/ws" {
        st.auth.note_activity(session);
    }
    let (body, paid) = take_body(head, received, head_len, length, peer, st)?;
    Ok(Request {
        head,
        caller,
        session,
        body,
        paid,
        head_len,
    })
}

fn host_refusal(rejection: HostRejection, peer: Option<SocketAddr>) -> Halt {
    let (stage, detail, status, reason) = match rejection {
        HostRejection::Misdirected => (
            "host_not_loopback",
            "Management API called with a Host that is neither loopback nor a configured public address. This may be a DNS rebinding attempt",
            "421 Misdirected Request",
            "Management API Host must be localhost or a loopback address, or an address in control_public_origins reached over HTTPS or through control_trusted_proxies",
        ),
        HostRejection::CrossOrigin => (
            "cross_origin",
            "Cross-origin management request",
            "403 Forbidden",
            "Cross-origin management requests are not allowed",
        ),
        HostRejection::NotAllowed => (
            "client_not_allowed",
            "Management request from a client outside control_allow",
            "403 Forbidden",
            "This address may not use the management server",
        ),
    };
    record_control_error(stage, peer, detail);
    Halt::Refused(status, reason)
}

fn take_body(
    head: &Head,
    received: Buffer,
    head_len: usize,
    length: usize,
    peer: Option<SocketAddr>,
    st: &AppState,
) -> Result<(String, Share), Halt> {
    if length == 0 {
        let (bytes, paid) = received.into_parts();
        paid.resize(bytes.capacity(), 0);
        return Ok((String::new(), paid));
    }
    if !content_type_allowed(&head.method, head.path(), head.content_type.as_deref()) {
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
    let (mut bytes, paid) = received.into_parts();
    if bytes.len() < head_len + length {
        return bad_request("HTTP request body was not fully received");
    }
    bytes.truncate(head_len + length);
    bytes.drain(..head_len);
    let text =
        String::from_utf8(bytes).or_else(|_| bad_request("Request body must be valid UTF-8"))?;
    let parse = match media_type(head.content_type.as_deref()) {
        "application/json" => json::memory_bound(&text),
        _ if takes_config_fragment(head.path()) => (st.controls.config_parse_memory)(&text),
        _ => 0,
    };
    if !paid.resize(0, parse) {
        return Err(if paid.held().saturating_add(parse) > st.requests.limit() {
            too_large(peer, length)
        } else {
            overloaded(peer)
        });
    }
    Ok((text, paid))
}

impl Request<'_> {
    fn serve(self, st: &AppState) -> Result<Outcome, Halt> {
        let Self {
            head,
            caller,
            session,
            body,
            paid,
            head_len,
        } = self;
        let auth = head.authorization();
        let (method, path) = (head.method.as_str(), head.path());
        // Before any session, so `route` never sees these bodies.
        if matches!((method, path), ("POST", "/v1/setup" | "/v1/login")) {
            if let Some((status, ctype, text)) = refuse_unlisted_field(method, path, &body) {
                let response = Response::new(status, ctype, "", text.into_bytes());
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
            ("GET", "/v1/auth") => handle_auth(auth, session, &caller, st),
            ("GET", "/v1/dashboard/ws") => {
                paid.resize(paid.held(), head_fields(head_len));
                return Ok(subscribe(auth, session, &head.websocket, &caller, paid, st));
            }
            _ => {
                let answer = route(
                    &head.method,
                    &head.target,
                    auth,
                    session,
                    &body,
                    &caller,
                    st,
                );
                drop(body);
                paid.resize(paid.held(), head_fields(head_len));
                let etag = answer
                    .etag
                    .as_ref()
                    .map(|tag| format!("ETag: \"{tag}\"\r\n"))
                    .unwrap_or_default();
                let mut response = Response::new(answer.status, answer.ctype, &etag, answer.body);
                response.paid = pay_for_response(st, method, path, response.held(), caller.peer)?;
                response
            }
        };
        Ok(Outcome::Response(response))
    }
}

/// Unpaid, a read is refused, but a change still goes out.
fn pay_for_response(
    st: &AppState,
    method: &str,
    path: &str,
    bytes: usize,
    peer: Option<SocketAddr>,
) -> Result<Option<Share>, Halt> {
    let paid = Share::new(st.requests.clone());
    if paid.resize(0, bytes) {
        return Ok(Some(paid));
    }
    if is_state_changing_request(method, path) {
        return Ok(None);
    }
    if bytes > st.requests.limit() {
        record_control_error("response_too_large", peer, bytes);
        return Err(Halt::Refused(
            "500 Internal Server Error",
            "Response is too large to send",
        ));
    }
    Err(overloaded(peer))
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

fn session_cookies<'a>(cookie: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> + Clone {
    cookie.split(';').filter_map(move |part| {
        let (name, value) = part.split_once('=')?;
        let value = value.trim();
        (name.trim() == key && !value.is_empty()).then_some(value)
    })
}

/// Browsers send same-named cookies of other paths too, so the first may be stale.
fn select_session_cookie<'a>(
    mut candidates: impl Iterator<Item = &'a str> + Clone,
    auth: &Auth,
) -> &'a str {
    let first = candidates.clone().next().unwrap_or_default();
    candidates
        .find(|token| auth.role_for_session(token).is_some())
        .unwrap_or(first)
}

fn control_security_headers() -> &'static str {
    "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'\r\n"
}

/// Browsers may otherwise read text as ISO-8859-1.
fn charset(ctype: &str) -> &'static str {
    let named = ctype
        .as_bytes()
        .windows(8)
        .any(|word| word.eq_ignore_ascii_case(b"charset="));
    if ctype.starts_with("text/") && !named {
        "; charset=utf-8"
    } else {
        ""
    }
}

fn retry_after(status: &str) -> &'static str {
    if status.starts_with("503") {
        "Retry-After: 1\r\n"
    } else {
        ""
    }
}

pub(super) struct Response {
    head: Vec<u8>,
    body: Cow<'static, [u8]>,
    written: usize,
    paid: Option<Share>,
}

impl Response {
    /// Sizes the head before writing it, so the buffer is allocated once.
    pub(super) fn new(
        status: &str,
        ctype: &str,
        extra: &str,
        body: impl Into<Cow<'static, [u8]>>,
    ) -> Self {
        let body = body.into();
        let parts = [
            "HTTP/1.1 ",
            status,
            "\r\nContent-Type: ",
            ctype,
            charset(ctype),
            "\r\n",
            control_security_headers(),
            retry_after(status),
            extra,
            "Content-Length: ",
        ];
        let end = "\r\nConnection: close\r\n\r\n";
        let digits = body
            .len()
            .checked_ilog10()
            .map_or(1, |log| log as usize + 1);
        let len = parts.iter().map(|part| part.len()).sum::<usize>() + digits + end.len();
        let mut head = Vec::with_capacity(len);
        for part in parts {
            head.extend_from_slice(part.as_bytes());
        }
        let _ = write!(head, "{}{end}", body.len());
        debug_assert_eq!(head.len(), len);
        Self {
            head,
            body,
            written: 0,
            paid: None,
        }
    }

    fn held(&self) -> usize {
        let body = match &self.body {
            Cow::Owned(body) => body.capacity(),
            Cow::Borrowed(_) => 0,
        };
        self.head.capacity() + body
    }

    /// At most what a client has the time of one message to take. False after the last of it.
    pub(super) fn write(&mut self, out: &mut Vec<u8>) -> bool {
        let len = self.head.len() + self.body.len();
        let end = len.min(self.written + MAX_DNS_WIRE_LEN);
        out.reserve(end - self.written);
        if let Some(head) = self.head.get(self.written..) {
            let count = head.len().min(end - self.written);
            out.extend_from_slice(&head[..count]);
            self.written += count;
        }
        let body = self.written.saturating_sub(self.head.len());
        out.extend_from_slice(&self.body[body..body + (end - self.written)]);
        self.written = end;
        end < len
    }

    pub(super) fn into_bytes(mut self) -> Vec<u8> {
        self.head.reserve_exact(self.body.len());
        self.head.extend_from_slice(&self.body);
        self.head
    }
}

/// Some browsers do not store a Secure cookie over plain loopback HTTP.
pub(super) fn session_cookie_header(caller: &Caller, token: &str, max_age: u64) -> String {
    let secure = if caller.public() { " Secure;" } else { "" };
    format!(
        "Set-Cookie: {}={token};{secure} HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}\r\n",
        caller.session_cookie()
    )
}

#[cfg(test)]
#[path = "../../tests/unit/api/http.rs"]
mod tests;
