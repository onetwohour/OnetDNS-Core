//! HTTP/1.1 requests to the control plane, their cookies, and the responses.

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

/// The methods the API knows. Any other gets 501 before it reaches a handler, as RFC 9110 asks.
const METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

/// For direct loopback connections.
pub(super) const SESSION_COOKIE: &str = "onetdns_session";

/// For requests to an HTTPS public origin. Browsers accept a `__Host-` cookie only with Secure,
/// Path=/ and no Domain, so other subdomains cannot overwrite it.
pub(super) const SECURE_SESSION_COOKIE: &str = "__Host-onetdns_session";

/// Strips the line ending; `None` when malformed.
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

/// Control characters are refused; a line break in a value would smuggle in a new header.
fn http_field_value(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte == b'\t' || (byte >= b' ' && byte != 0x7f))
}

/// The connection a request came on.
#[derive(Clone, Copy)]
pub(super) struct ConnInfo {
    pub(super) peer: SocketAddr,
    pub(super) local_port: u16,
    pub(super) https: bool,
}

/// What a request leads to.
pub(super) enum Outcome {
    Response(Response),
    /// The connection goes on as a dashboard's.
    Dashboard(Subscriber),
}

/// Whether a `Prefer` header value contains `respond-async` (RFC 7240).
fn prefers_respond_async(value: &str) -> bool {
    value.split(',').any(|preference| {
        preference
            .split(';')
            .next()
            .is_some_and(|token| token.trim().eq_ignore_ascii_case("respond-async"))
    })
}

/// `received` holds the whole request, in memory a share of `st.requests` pays for. Checks the
/// request line and headers within limits, Host and Origin, takes the body, authenticates, then
/// routes. State-changing requests take the mutation lock, or concurrent config applies overwrite
/// each other.
pub(super) fn answer(received: Buffer, conn: ConnInfo, st: &AppState) -> Outcome {
    parse_and_serve(received, conn, st).unwrap_or_else(|halt| Outcome::Response(halt.response()))
}

fn parse_and_serve(received: Buffer, conn: ConnInfo, st: &AppState) -> Result<Outcome, Halt> {
    let peer = Some(conn.peer);
    let (head, head_len) = read_head(&received, st.requests.limit(), peer)?;
    // The CA sends the domain being issued as Host. This read-only GET returns only values meant
    // to be public, so rebinding gains nothing and the Host check is skipped.
    if head.method == "GET" && head.path().starts_with("/.well-known/acme-challenge/") {
        let caller = Caller::direct(peer);
        let answer = route(&head.method, head.path(), "", "", "", &caller, st);
        let response = Response::new(answer.status, answer.ctype, "", answer.body);
        return Ok(Outcome::Response(response));
    }
    accept(&head, received, head_len, conn, st)?.serve(st)
}

/// Why a request gets no further than its checks.
pub(super) enum Halt {
    /// The status and the reason to refuse it with.
    Refused(&'static str, &'static str),
    /// The memory for requests cannot hold this one now. It fits once others are answered.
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
                "Retry-After: 1\r\n",
                b"Management request buffer limit reached".as_slice(),
            ),
        }
    }
}

/// Turns a request away for want of memory.
pub(super) fn overloaded(peer: Option<SocketAddr>) -> Halt {
    record_control_error(
        "request_budget",
        peer,
        "Management requests hold all the memory they may use",
    );
    Halt::Overloaded
}

/// Refuses a request too large for the memory requests may hold even when no other holds any.
pub(super) fn too_large(peer: Option<SocketAddr>, bytes: usize) -> Halt {
    record_control_error("body_too_large", peer, bytes);
    Halt::Refused("413 Payload Too Large", "Request body is too large")
}

fn bad_request<T>(reason: &'static str) -> Result<T, Halt> {
    Err(Halt::Refused("400 Bad Request", reason))
}

/// A request line and the header fields the control plane reads.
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
    /// `If-None-Match: *`. Tags there ask about cached copies, which no response here allows.
    create_only: bool,
    /// The dashboard marks the requests it makes on its own.
    background: bool,
    websocket: Handshake,
}

impl Head {
    /// Routes match the path alone; with the query string, `/?x=1` and `/healthz?src=lb` would 404
    /// or 401.
    fn path(&self) -> &str {
        self.target
            .split_once('?')
            .map_or(self.target.as_str(), |(path, _)| path)
    }

    fn authorization(&self) -> &str {
        self.authorization.as_deref().unwrap_or("")
    }

    /// Takes in one header field; fields the control plane does not read are skipped.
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

/// Keeps a header field that may appear only once.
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

/// Joins the values of a repeated list field with commas, as one field carries them.
fn append_list(list: &mut String, value: &str) {
    if !list.is_empty() {
        list.push(',');
    }
    list.push_str(value);
}

/// The head at the start of `received` and its length. The share of `received` then also pays
/// for the head's fields, [`head_fields`] bytes.
fn read_head(
    received: &Buffer,
    limit: usize,
    peer: Option<SocketAddr>,
) -> Result<(Head, usize), Halt> {
    // Without its end, the head is all of `received`; the parser finds what is missing.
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

/// Fields copied out of a head of `len` bytes take at most twice that: a joined list doubles.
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

/// The request line and header fields in `text`, refusing what breaks HTTP/1.1 framing.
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

/// A request that passed every check before its handler.
struct Request<'a> {
    head: &'a Head,
    caller: Caller,
    session: &'a str,
    body: String,
    /// Pays for `body`, the JSON its handler parses from it, and the head's fields.
    paid: Share,
    head_len: usize,
}

/// Checks who sent the request, its size, and its CSRF token, then takes the body from `received`,
/// the whole request, whose head is its first `head_len` bytes.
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
    // The dashboard marks the requests it makes on its own and opens its stream on its own. Counted
    // as activity, they would keep an unattended screen signed in until the absolute limit.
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

/// Records why `control_caller` turned the request away.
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

/// Takes the body that follows the head once its content type fits the path. The share then pays
/// for the body, the most its parser holds, and the head's fields; without a body, for the fields.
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
    /// Hands the request to the handler for its path.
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
        // Setup and sign-in come before any session, so `route` never sees their bodies.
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
                // The head stays until the request is answered.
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

/// The response pays like a request. Unpaid, a read is refused, but a change still goes out.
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

/// A Content-Type value without its parameters; empty when there is none.
fn media_type(value: Option<&str>) -> &str {
    value
        .and_then(|raw| raw.split(';').next())
        .unwrap_or("")
        .trim()
}

/// Refusing content types a browser can send without a preflight is the CSRF defense.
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

/// Paths whose body is a fragment of the config file.
fn takes_config_fragment(path: &str) -> bool {
    matches!(
        path,
        "/v1/config/validate" | "/v1/config/diff" | "/v1/config/apply"
    )
}

/// Joins repeated Cookie headers.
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

/// Every value of the cookie named `key`; names can repeat.
fn session_cookies<'a>(cookie: &'a str, key: &'a str) -> impl Iterator<Item = &'a str> + Clone {
    cookie.split(';').filter_map(move |part| {
        let (name, value) = part.split_once('=')?;
        let value = value.trim();
        (name.trim() == key && !value.is_empty()).then_some(value)
    })
}

/// Picks the valid one among several session cookies. Browsers send same-named cookies with
/// different paths or domains, and taking only the first can make a stale value look like a
/// sign-out.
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

/// UTF-8 for text, which browsers may otherwise read as ISO-8859-1; none for JSON, always UTF-8.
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

/// A response, which goes out in pieces as the client takes them.
pub(super) struct Response {
    head: Vec<u8>,
    body: Cow<'static, [u8]>,
    /// How much of the two has been written.
    written: usize,
    paid: Option<Share>,
}

impl Response {
    /// Sizes the head before writing it, so the buffer is allocated once and holds nothing more.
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

    /// A body built into the binary takes no memory of its own.
    fn held(&self) -> usize {
        let body = match &self.body {
            Cow::Owned(body) => body.capacity(),
            Cow::Borrowed(_) => 0,
        };
        self.head.capacity() + body
    }

    /// Appends to `out` as much as a client has the time of one message to take. False once that
    /// was the last of it.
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

/// A `max_age` of 0 deletes the cookie. Secure is set only for an HTTPS public origin; some
/// browsers do not store a Secure cookie over plain loopback HTTP.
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
