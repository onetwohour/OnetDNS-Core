//! HTTP/1.1 on a control connection: requests, cookies, and responses.

use std::borrow::Cow;
use std::io::{BufRead, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::json;
use onetdns_core::memory::{Buffer, Share};
use onetdns_core::tcp::DeadlineTcp;

use super::admission::{RequestScan, SharedTcp, CONTROL_ADMISSION_READ_BYTES};
use super::auth::Auth;
use super::caller::{control_caller, Caller, HostRejection};
use super::controls::FilterApply;
use super::failures::record_control_error;
use super::login::{handle_auth, handle_login, handle_logout, handle_setup};
use super::precondition::IfMatch;
use super::route::{is_state_changing_request, refuse_unlisted_field, route};
use super::serve::{ConnectionEnd, CONTROL_WRITE_TIMEOUT_SECS};
use super::websocket::{handle_dashboard_websocket, Handshake};
use super::AppState;

const MAX_REQUEST_LINE: usize = 8 * 1024;
const MAX_HEADER_LINE: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// The longest request head read: the request line, the header lines and the blank line, each
/// with its CRLF.
pub(super) const MAX_REQUEST_HEAD: usize = MAX_REQUEST_LINE + MAX_HEADER_BYTES;
const MAX_HEADERS: usize = 100;
/// The methods the API knows. Any other gets 501 before it reaches a handler, as RFC 9110 asks.
const METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

/// For direct loopback connections.
pub(super) const SESSION_COOKIE: &str = "onetdns_session";

/// For requests to an HTTPS public origin. Browsers accept a `__Host-` cookie only with Secure,
/// Path=/ and no Domain, so other subdomains cannot overwrite it.
pub(super) const SECURE_SESSION_COOKIE: &str = "__Host-onetdns_session";

/// Errors when the line exceeds the limit.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max: usize,
) -> std::io::Result<usize> {
    reader.take(max.saturating_add(1) as u64).read_line(out)
}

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

pub(super) fn handle_conn_until_shutdown(
    stream: SharedTcp,
    st: &AppState,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    request_deadline: Instant,
    received: Buffer,
) -> std::io::Result<()> {
    let end = ConnectionEnd {
        drain: Some(shutdown),
        stop: Vec::new(),
    };
    handle_conn_inner(stream, st, &end, request_deadline, received)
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

/// Reads the rest of the request into `received`, the bytes read so far in memory a share of
/// `st.requests` pays for, then parses it there. Checks the request line and headers within limits,
/// Host and Origin, takes the body, authenticates, then routes. State-changing requests take the
/// mutation lock, or concurrent config applies overwrite each other.
pub(super) fn handle_conn_inner(
    stream: SharedTcp,
    st: &AppState,
    end: &ConnectionEnd,
    request_deadline: Instant,
    mut received: Buffer,
) -> std::io::Result<()> {
    let peer = stream.peer_addr().ok();
    let local_port = stream.local_addr()?.port();
    let mut reader = DeadlineTcp::new(stream.clone(), request_deadline);
    if let Some(drain) = &end.drain {
        reader = reader.drain_on(drain.clone());
    }
    for stop in &end.stop {
        reader = reader.stop_on(stop.clone());
    }
    if let Err(halt) = read_request(&mut reader, &mut received, st.requests.limit(), peer) {
        return halt.end(stream);
    }
    let mut rest: &[u8] = &received;
    let head = match read_head(&mut rest) {
        Ok(head) => head,
        Err(halt) => return halt.end(stream),
    };
    let head_len = received.len() - rest.len();
    // The CA sends the domain being issued as Host. This read-only GET returns only values meant
    // to be public, so rebinding gains nothing and the Host check is skipped.
    if head.method == "GET" && head.path().starts_with("/.well-known/acme-challenge/") {
        let answer = route(
            &head.method,
            head.path(),
            "",
            "",
            "",
            &Caller::direct(peer),
            st,
        );
        return write_simple(stream, answer.status, answer.ctype, "", &answer.body);
    }
    match accept(
        head,
        received,
        head_len,
        peer,
        local_port,
        stream.is_tls(),
        st,
    ) {
        Ok(request) => request.serve(stream, st, end),
        Err(halt) => halt.end(stream),
    }
}

/// Reads into `received` until it holds every byte the parser will read, as admission does for a
/// plain connection; a request already whole reads nothing more. A peer that stops early leaves the
/// parser to find what is missing.
fn read_request<R: Read>(
    reader: &mut R,
    received: &mut Buffer,
    limit: usize,
    peer: Option<SocketAddr>,
) -> Result<(), Halt> {
    let mut scan = RequestScan::Head { searched: 0 };
    let mut scratch = [0u8; CONTROL_ADMISSION_READ_BYTES];
    loop {
        let required = scan.required(received, limit);
        if received.len() >= required {
            return Ok(());
        }
        let wanted = (required - received.len()).min(scratch.len());
        let read = reader.read(&mut scratch[..wanted])?;
        if read == 0 {
            return Ok(());
        }
        if !received.extend(&scratch[..read], required) {
            record_overloaded(peer);
            return Err(Halt::Overloaded);
        }
    }
}

/// How a connection ends before a handler answers it.
enum Halt {
    /// The client closed it without sending a request.
    Closed,
    /// The request is refused with this status and reason.
    Refused(&'static str, &'static str),
    /// The memory for requests cannot hold this one now.
    Overloaded,
    Failed(std::io::Error),
}

impl From<std::io::Error> for Halt {
    fn from(error: std::io::Error) -> Self {
        Self::Failed(error)
    }
}

impl Halt {
    fn end(self, stream: SharedTcp) -> std::io::Result<()> {
        match self {
            Self::Closed => Ok(()),
            Self::Refused(status, reason) => write_simple(stream, status, "text/plain", "", reason),
            Self::Overloaded => write_overloaded(stream),
            Self::Failed(error) => Err(error),
        }
    }
}

/// Turns away a request while the memory for requests is spent; it fits once others are answered.
pub(super) fn write_overloaded(stream: SharedTcp) -> std::io::Result<()> {
    write_simple(
        stream,
        "503 Service Unavailable",
        "text/plain",
        "Retry-After: 1\r\n",
        "Management request buffer limit reached",
    )
}

/// Recorded each time a request is turned away for want of memory.
pub(super) fn record_overloaded(peer: Option<SocketAddr>) {
    record_control_error(
        "request_budget",
        peer,
        "Management requests hold all the memory they may use",
    );
}

/// Refuses a request too large for the memory requests may hold even when no other holds any.
fn too_large(peer: Option<SocketAddr>, bytes: usize) -> Halt {
    record_control_error("body_too_large", peer, bytes);
    Halt::Refused("413 Payload Too Large", "Request body is too large")
}

/// Records a request as `too_large` does and writes its refusal to `stream`.
pub(super) fn write_too_large(
    stream: SharedTcp,
    peer: Option<SocketAddr>,
    bytes: usize,
) -> std::io::Result<()> {
    too_large(peer, bytes).end(stream)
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

/// Reads the request line and the header fields, refusing what breaks HTTP/1.1 framing or the
/// limits.
fn read_head<R: BufRead>(reader: &mut R) -> Result<Head, Halt> {
    let mut line = String::new();
    if read_bounded_line(reader, &mut line, MAX_REQUEST_LINE)? == 0 {
        return Err(Halt::Closed);
    }
    if line.len() > MAX_REQUEST_LINE {
        return Err(Halt::Refused(
            "414 URI Too Long",
            "Request target is too long",
        ));
    }
    let Some(request_line) = http_line(&line) else {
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
    read_fields(reader, &mut head)?;
    if head.host.is_none() {
        return bad_request("Missing Host header");
    }
    Ok(head)
}

/// Reads header fields up to the empty line that ends them.
fn read_fields<R: BufRead>(reader: &mut R, head: &mut Head) -> Result<(), Halt> {
    let mut bytes = 0usize;
    let mut count = 0usize;
    let mut line = String::new();
    loop {
        line.clear();
        if read_bounded_line(reader, &mut line, MAX_HEADER_LINE)? == 0 {
            return bad_request("HTTP headers were not fully received");
        }
        bytes = bytes.saturating_add(line.len());
        count = count.saturating_add(1);
        if line.len() > MAX_HEADER_LINE || bytes > MAX_HEADER_BYTES || count > MAX_HEADERS {
            return Err(Halt::Refused(
                "431 Request Header Fields Too Large",
                "HTTP headers exceed the size or count limit",
            ));
        }
        let Some(field) = http_line(&line) else {
            return bad_request("HTTP header line must end with CRLF");
        };
        if field.is_empty() {
            return Ok(());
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
}

/// A request that passed every check before its handler.
struct Request {
    head: Head,
    caller: Caller,
    /// Every session cookie sent; signing out ends them all.
    sessions: Vec<String>,
    session: String,
    body: String,
    /// Pays for `body`, and for the JSON its handler parses from it, until the request is answered.
    _paid: Option<Share>,
}

/// Checks who sent the request, its size, and its CSRF token, then takes the body from `received`,
/// the whole request, whose head is its first `head_len` bytes.
fn accept(
    head: Head,
    received: Buffer,
    head_len: usize,
    peer: Option<SocketAddr>,
    local_port: u16,
    https: bool,
    st: &AppState,
) -> Result<Request, Halt> {
    let mut caller = control_caller(
        &st.proxy.load(),
        peer,
        local_port,
        head.host.as_deref().unwrap_or_default(),
        head.origin.as_deref(),
        &head.forwarded_for,
        https,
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
    let sessions = cookie_values(&head.cookie, caller.session_cookie());
    let session = select_session_cookie(&sessions, &st.auth);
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
        st.auth.note_activity(&session);
    }
    let (body, paid) = take_body(&head, received, head_len, length, peer, st)?;
    Ok(Request {
        head,
        caller,
        sessions,
        session,
        body,
        _paid: paid,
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

/// Takes the body of `length` bytes that follows the head in `received`, once its content type is
/// one the path takes, so it stays in the memory its share pays for. That share then also pays for
/// the most its handler's parser can hold for a JSON body or a config fragment. A request without
/// a body gives its memory back at once: the dashboard stream is one, and it stays open for hours.
fn take_body(
    head: &Head,
    received: Buffer,
    head_len: usize,
    length: usize,
    peer: Option<SocketAddr>,
    st: &AppState,
) -> Result<(String, Option<Share>), Halt> {
    if length == 0 {
        return Ok((String::new(), None));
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
        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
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
        if paid.held().saturating_add(parse) > st.requests.limit() {
            return Err(too_large(peer, length));
        }
        record_overloaded(peer);
        return Err(Halt::Overloaded);
    }
    Ok((text, Some(paid)))
}

impl Request {
    /// Hands the request to the handler for its path.
    fn serve(self, stream: SharedTcp, st: &AppState, end: &ConnectionEnd) -> std::io::Result<()> {
        let Self {
            head,
            caller,
            sessions,
            session,
            body,
            _paid: paid,
        } = self;
        let auth = head.authorization();
        let (method, path) = (head.method.as_str(), head.path());
        // Setup and sign-in come before any session, so `route` never sees their bodies.
        if matches!((method, path), ("POST", "/v1/setup" | "/v1/login")) {
            if let Some((status, ctype, text)) = refuse_unlisted_field(method, path, &body) {
                return write_simple(stream, status, ctype, "", text.as_bytes());
            }
        }
        match (method, path) {
            ("POST", "/v1/setup") => handle_setup(stream, &body, &caller, st),
            ("POST", "/v1/login") => handle_login(stream, &body, &caller, st),
            ("POST", "/v1/logout") => handle_logout(stream, &sessions, &caller, st),
            ("GET", "/v1/auth") => handle_auth(stream, auth, &session, &caller, st),
            ("GET", "/v1/dashboard/ws") => handle_dashboard_websocket(
                stream,
                auth,
                &session,
                &head.websocket,
                &caller,
                st,
                end,
            ),
            _ => {
                let answer = route(
                    &head.method,
                    &head.target,
                    auth,
                    &session,
                    &body,
                    &caller,
                    st,
                );
                drop((body, paid));
                let etag = answer
                    .etag
                    .as_ref()
                    .map(|tag| format!("ETag: \"{tag}\"\r\n"))
                    .unwrap_or_default();
                let response = Response::new(answer.status, answer.ctype, &etag, &answer.body);
                let owned = match &answer.body {
                    Cow::Owned(body) => body.capacity(),
                    Cow::Borrowed(_) => 0,
                };
                let bytes = owned + response.held();
                match pay_for_response(st, method, path, bytes, caller.peer) {
                    Ok(_paid) => response.send(stream),
                    Err(halt) => {
                        drop(response);
                        drop(answer);
                        halt.end(stream)
                    }
                }
            }
        }
    }
}

/// A response is held until the client has read it all, which a slow client can stretch to the
/// write limit, so the memory for requests pays for it as it does for a request. When that memory
/// cannot, a request that changed nothing is turned away as one would be that it cannot hold. A
/// change is already made, so its response goes out unpaid rather than tell the client otherwise.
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
    record_overloaded(peer);
    Err(Halt::Overloaded)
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

/// Every value with this name; names can repeat.
fn cookie_values(cookie: &str, key: &str) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == key {
                let value = v.trim();
                if !value.is_empty() && !values.iter().any(|item| item.as_str() == value) {
                    values.push(value.to_string());
                }
            }
        }
    }
    values
}

/// Picks the valid one among several session cookies. Browsers send same-named cookies with
/// different paths or domains, and taking only the first can make a stale value look like a
/// sign-out.
fn select_session_cookie(candidates: &[String], auth: &Auth) -> String {
    candidates
        .iter()
        .find(|token| auth.role_for_session(token.as_str()).is_some())
        .cloned()
        .or_else(|| candidates.first().cloned())
        .unwrap_or_default()
}

fn control_security_headers() -> &'static str {
    "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'\r\n"
}

/// What follows `ctype` in the header. Without a charset, text responses may be read as ISO-8859-1
/// and Korean bodies break. JSON is UTF-8 by spec, so it gets none.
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

pub(super) fn write_simple(
    stream: SharedTcp,
    status: &str,
    ctype: &str,
    extra: &str,
    body: impl AsRef<[u8]>,
) -> std::io::Result<()> {
    Response::new(status, ctype, extra, body.as_ref()).send(stream)
}

/// A response as it goes out: its head and as much of the body as one TLS record carries in one
/// buffer, then the rest of the body from where it is. A short response is one write, and so one
/// record over TLS; a long one is cut into records where one write of it all would cut it, and its
/// body is never copied whole.
pub(super) struct Response<'a> {
    first: Vec<u8>,
    rest: &'a [u8],
}

impl<'a> Response<'a> {
    /// Sizes the head before writing it, so the buffer is allocated once and holds nothing more.
    pub(super) fn new(status: &str, ctype: &str, extra: &str, body: &'a [u8]) -> Self {
        let head = [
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
        let head_len = head.iter().map(|part| part.len()).sum::<usize>() + digits + end.len();
        let room = onetdns_tls::MAX_FRAGMENT.saturating_sub(head_len);
        let (start, rest) = body.split_at(room.min(body.len()));
        let mut first = Vec::with_capacity(head_len + start.len());
        for part in head {
            first.extend_from_slice(part.as_bytes());
        }
        let _ = write!(first, "{}{end}", body.len());
        debug_assert_eq!(first.len(), head_len);
        first.extend_from_slice(start);
        Self { first, rest }
    }

    /// What it holds besides the body it borrows.
    pub(super) fn held(&self) -> usize {
        self.first.capacity()
    }

    pub(super) fn send(self, mut stream: SharedTcp) -> std::io::Result<()> {
        stream.set_write_deadline(Instant::now() + Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS));
        stream.write_all(&self.first)?;
        stream.write_all(self.rest)?;
        stream.flush()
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
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    use onetdns_core::memory::Budget;
    use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

    use crate::api::auth::{Role, UserCred};
    use crate::api::failures::control_error_count;
    use crate::api::route::status_code;
    use crate::api::testing::{
        exchange, handle_conn, hash_eventually, login_eventually, raw_control_request, test_state,
        TEST_REQUEST_BYTES,
    };
    use crate::api::Controls;

    #[test]
    /// However many writes a response takes, a client reading slowly cannot hold it past the limit.
    fn a_response_has_until_the_write_limit_to_go_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let stream = SharedTcp::new(server);
        let limit = Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS);
        let before = Instant::now();
        write_simple(stream.clone(), "200 OK", "text/plain", "", "x").unwrap();
        let deadline = stream.write_deadline().expect("응답에 쓰기 기한이 없음");
        assert!(
            deadline >= before + limit && deadline <= Instant::now() + limit,
            "응답 쓰기 기한이 상한과 다름"
        );
    }

    #[test]
    /// Ambiguous body framing is what request smuggling exploits.
    fn ambiguous_http_syntax_is_rejected() {
        for request in [
            b"GET\t/v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
            b"GET /v1/auth HTTP/1.1\nHost: localhost\n\n".as_slice(),
            b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nX-Test\x01: ignored\r\n\r\n".as_slice(),
            b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nContent-Length: +0\r\n\r\n".as_slice(),
        ] {
            let response = raw_control_request(request);
            assert!(
                response.starts_with("HTTP/1.1 400 Bad Request"),
                "ambiguous request was accepted: {response}"
            );
        }
    }

    #[test]
    /// The audit log keeps the method, so one the API does not know would let anyone fill it.
    fn an_unknown_method_is_not_implemented() {
        let response = raw_control_request(b"TRACE /v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(
            response.starts_with("HTTP/1.1 501 Not Implemented"),
            "{response}"
        );
    }

    #[test]
    /// A listener that reads the head before handing the connection over reads this much.
    fn the_longest_head_read_is_max_request_head() {
        // The longest request line, then header lines that bring the head to the limit plus
        // `extra`.
        let request = |extra: usize| {
            let mut head = b"GET /v1/auth?".to_vec();
            head.resize(MAX_REQUEST_LINE - b" HTTP/1.1\r\n".len(), b'q');
            head.extend_from_slice(b" HTTP/1.1\r\nHost: localhost\r\n");
            let mut fill = MAX_REQUEST_HEAD + extra - head.len() - b"\r\n".len();
            while fill > 0 {
                let line = fill.min(MAX_HEADER_LINE);
                head.extend_from_slice(b"X-Fill: ");
                head.resize(head.len() + line - b"X-Fill: \r\n".len(), b'a');
                head.extend_from_slice(b"\r\n");
                fill -= line;
            }
            head.extend_from_slice(b"\r\n");
            head
        };
        let status = |request: &[u8]| {
            let response = raw_control_request(request);
            response.lines().next().unwrap_or_default().to_string()
        };
        assert_eq!(request(0).len(), MAX_REQUEST_HEAD);
        assert_eq!(
            status(&request(0)),
            status(b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            "상한 길이의 헤드를 받지 않았습니다"
        );
        assert!(status(&request(1)).starts_with("HTTP/1.1 431"));
    }

    #[test]
    fn respond_async_is_read_as_one_preference_among_others() {
        for value in [
            "respond-async",
            "RESPOND-ASYNC",
            "wait=10, respond-async",
            "respond-async; foo=bar",
        ] {
            assert!(prefers_respond_async(value), "{value}");
        }
        for value in ["", "wait=10", "respond-asyncx", "x=respond-async"] {
            assert!(!prefers_respond_async(value), "{value}");
        }
    }

    #[test]
    fn text_responses_declare_utf8() {
        let declared = |ctype| {
            let response = Response::new("200 OK", ctype, "", b"");
            let head = String::from_utf8(response.first).unwrap();
            let line = head.lines().find(|line| line.starts_with("Content-Type: "));
            line.unwrap()["Content-Type: ".len()..].to_string()
        };
        assert_eq!(declared("text/plain"), "text/plain; charset=utf-8");
        assert_eq!(
            declared("text/plain; version=0.0.4"),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        assert_eq!(
            declared("text/html; Charset=UTF-8"),
            "text/html; Charset=UTF-8",
            "이미 밝혔으면 덧붙이지 않습니다"
        );
        assert_eq!(
            declared("application/json"),
            "application/json",
            "JSON은 규격상 UTF-8이라 붙이지 않습니다"
        );
    }

    #[test]
    fn repeated_cookie_header_fields_are_accepted_by_http_parser() {
        let st = test_state("adm", "ro");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let addr = listener.local_addr().expect("test listener address");

        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                handle_conn(deadline_accept(&listener), &st).expect("handle test request");
            });

            let mut client = deadline_connect(addr);
            let request = concat!(
                "GET /v1/auth HTTP/1.1\r\n",
                "Host: localhost\r\n",
                "Cookie: theme=dark\r\n",
                "Cookie: onetdns_session=stale\r\n",
                "Connection: close\r\n",
                "\r\n"
            );
            std::io::Write::write_all(&mut client, request.as_bytes()).expect("write test request");
            let mut response = String::new();
            std::io::Read::read_to_string(&mut client, &mut response).expect("read test response");
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
            assert!(
                response.contains("X-Content-Type-Options: nosniff"),
                "{response}"
            );
            assert!(response.contains("Content-Security-Policy:"), "{response}");
            assert!(response.contains("Cache-Control: no-store"), "{response}");

            server.join().expect("join test server");
        });
    }

    #[test]
    /// These rejections happen before the audit path; uncounted, attacks would show in neither the
    /// log nor the dashboard.
    fn pre_auth_rejections_are_recorded() {
        let before_host = control_error_count("host_not_loopback");
        let before_origin = control_error_count("cross_origin");
        let before_body = control_error_count("body_too_large");
        let before_type = control_error_count("content_type");

        let _ = raw_control_request(b"GET /v1/auth HTTP/1.1\r\nHost: evil.example\r\n\r\n");
        let _ = raw_control_request(
            b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\n\r\n",
        );
        // The head counts too, so a body as long as all the memory for requests is too large.
        let oversized = format!(
            "POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\n\
             Content-Length: {TEST_REQUEST_BYTES}\r\n\r\n"
        );
        let _ = raw_control_request(oversized.as_bytes());
        let _ = raw_control_request(
            b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
        );

        assert!(
            control_error_count("host_not_loopback") > before_host,
            "리바인딩 거절이 기록되지 않았습니다"
        );
        assert!(
            control_error_count("cross_origin") > before_origin,
            "교차 출처 거절이 기록되지 않았습니다"
        );
        assert!(
            control_error_count("body_too_large") > before_body,
            "본문 크기 초과 거절이 기록되지 않았습니다"
        );
        assert!(
            control_error_count("content_type") > before_type,
            "Content-Type 거절이 기록되지 않았습니다"
        );
    }

    #[test]
    fn repeated_cookie_headers_are_combined() {
        let mut cookie = String::new();
        append_cookie_header(&mut cookie, "theme=dark");
        append_cookie_header(&mut cookie, "onetdns_session=token-a; lang=ko");

        assert_eq!(cookie, "theme=dark; onetdns_session=token-a; lang=ko");
        assert_eq!(
            cookie_values(&cookie, "onetdns_session"),
            vec!["token-a".to_string()]
        );
    }

    #[test]
    fn same_name_session_cookies_keep_distinct_values_without_duplicates() {
        let cookie = "onetdns_session=stale; onetdns_session=active; onetdns_session=active";
        assert_eq!(
            cookie_values(cookie, "onetdns_session"),
            vec!["stale".to_string(), "active".to_string()]
        );
    }

    #[test]
    fn valid_session_cookie_is_preferred_over_stale_duplicate() {
        let auth = Auth::new(vec![], vec![]).with_users(vec![UserCred {
            name: "alice".to_string(),
            hash: hash_eventually("s3cret-passphrase").into(),
            role: Role::Admin,
        }]);
        let Ok((active, _, _)) = login_eventually(&auth, "alice", "s3cret-passphrase") else {
            panic!("login");
        };
        let candidates = vec!["stale".to_string(), active.clone()];

        assert_eq!(select_session_cookie(&candidates, &auth), active);
    }

    #[test]
    fn a_wrong_bearer_is_not_replaced_by_the_session_cookie() {
        let mut st = test_state("adm", "ro");
        st.auth = Arc::new(Auth::new(vec![], vec![]).with_users(vec![UserCred {
            name: "alice".into(),
            hash: hash_eventually("s3cret-passphrase").into(),
            role: Role::Admin,
        }]));
        let Ok((session, _, _)) = login_eventually(st.auth.as_ref(), "alice", "s3cret-passphrase")
        else {
            panic!("login ok");
        };
        assert_eq!(
            st.auth.resolve("garbage", &session),
            None,
            "틀린 베어러 뒤에서 세션으로 인증됨"
        );
        assert_eq!(st.auth.resolve("", &session), Some(Role::Admin));
        let with_wrong_bearer = route(
            "POST",
            "/v1/cache/flush",
            "Bearer garbage",
            &session,
            "",
            &Caller::direct(None),
            &st,
        );
        assert_eq!(status_code(with_wrong_bearer.status), 401);

        let request = format!(
            "POST /v1/cache/flush HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer garbage\r\n\
             Cookie: onetdns_session={session}\r\nContent-Length: 0\r\n\r\n"
        );
        let response = exchange(&st, &request);
        assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    }

    #[test]
    /// A screen left open keeps polling; were that activity, it would stay signed in for a day.
    fn only_requests_a_person_makes_restart_the_idle_time() {
        let mut st = test_state("adm", "ro");
        st.auth = Arc::new(Auth::new(vec![], vec![]).with_users(vec![UserCred {
            name: "alice".into(),
            hash: hash_eventually("s3cret-passphrase").into(),
            role: Role::Admin,
        }]));
        let Ok((session, _, _)) = login_eventually(st.auth.as_ref(), "alice", "s3cret-passphrase")
        else {
            panic!("login ok");
        };
        let get = |path: &str, extra: &str| {
            format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Cookie: onetdns_session={session}\r\n\r\n"
            )
        };
        let signed_in = st.auth.idle_expiry_ms(&session).unwrap();
        // Sessions are timed by a clock that moves in coarse ticks on Windows; a request within the
        // tick of the sign-in could not move the idle time.
        let millis = || onetdns_core::uptime().as_millis();
        let read_at = millis();
        while millis() == read_at {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let polled = exchange(&st, &get("/v1/stats", "X-OnetDNS-Background: 1\r\n"));
        assert!(polled.starts_with("HTTP/1.1 200"), "{polled}");
        let _ = exchange(&st, &get("/v1/dashboard/ws", ""));
        assert_eq!(
            st.auth.idle_expiry_ms(&session),
            Some(signed_in),
            "자동 요청과 스트림은 비활성 시간을 늘리지 않아야 합니다"
        );

        let _ = exchange(&st, &get("/v1/stats", ""));
        assert!(
            st.auth.idle_expiry_ms(&session).unwrap() > signed_in,
            "사람이 보낸 요청은 비활성 시간을 다시 시작해야 합니다"
        );
    }

    /// Gives a byte a read, as a peer sending slowly does.
    struct Trickle<'a>(&'a [u8]);

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some((&first, rest)) = self.0.split_first() else {
                return Ok(0);
            };
            buf[0] = first;
            self.0 = rest;
            Ok(1)
        }
    }

    #[test]
    /// A request is read until its head and Content-Length say it is whole, and no further. One the
    /// memory for requests cannot hold beside the others is turned away, and that is recorded.
    fn a_request_is_read_whole_into_memory_its_share_pays_for() {
        let request =
            b"POST /v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n{}{}";
        let budget = Arc::new(Budget::new(1 << 20));
        let mut received = Buffer::new(Share::new(budget.clone()));
        let sent = [request.as_slice(), b"next"].concat();
        assert!(read_request(&mut Trickle(&sent), &mut received, budget.limit(), None).is_ok());
        assert_eq!(&*received, request);
        drop(received);

        let other = Share::new(budget.clone());
        assert!(other.resize(0, budget.limit()));
        let mut large = format!(
            "POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            budget.limit() / 2
        )
        .into_bytes();
        large.resize(large.len() + budget.limit() / 2, b'x');
        let mut received = Buffer::new(Share::new(budget.clone()));
        let before = control_error_count("request_budget");
        assert!(matches!(
            read_request(&mut large.as_slice(), &mut received, budget.limit(), None),
            Err(Halt::Overloaded)
        ));
        assert!(control_error_count("request_budget") > before);
        assert!(received.share().held() <= budget.limit() / 2);
    }

    /// `request` in a buffer just its length, paid for by a share of `budget`.
    fn paid(budget: &Arc<Budget>, request: &[u8]) -> Buffer {
        let mut received = Buffer::new(Share::new(budget.clone()));
        assert!(received.extend(request, request.len()));
        received
    }

    /// The test server's state with `bytes` of memory for requests.
    fn state_with(bytes: usize) -> AppState {
        AppState {
            requests: Arc::new(Budget::new(bytes)),
            ..test_state("adm", "ro")
        }
    }

    #[test]
    /// The dashboard stream has no body and stays open for hours, so its request memory goes before
    /// it is served.
    fn a_request_without_a_body_holds_no_memory() {
        let st = test_state("adm", "ro");
        let request = b"GET /v1/dashboard/ws HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let head = Head {
            method: "GET".into(),
            target: "/v1/dashboard/ws".into(),
            ..Head::default()
        };
        let received = paid(&st.requests, request);
        let Ok((body, share)) = take_body(&head, received, request.len(), 0, None, &st) else {
            panic!("본문 없는 요청을 거절했습니다");
        };
        assert!(body.is_empty() && share.is_none());
        assert_eq!(
            st.requests.used(),
            0,
            "본문 없는 요청이 메모리를 쥐었습니다"
        );
    }

    #[test]
    /// A JSON body's share also pays for the most its parse can hold. A body the memory for
    /// requests cannot hold even alone is too large; one it cannot hold beside the others waits.
    fn a_json_body_pays_for_its_parse() {
        let body = r#"{"username":"alice","password":"s3cret-passphrase"}"#;
        let request = format!(
            "POST /v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let head_len = request.len() - body.len();
        let needed = request.len() + json::memory_bound(body);
        let head = Head {
            method: "POST".into(),
            target: "/v1/login".into(),
            content_type: Some("application/json".into()),
            ..Head::default()
        };
        let take = |st: &AppState| {
            let received = paid(&st.requests, request.as_bytes());
            take_body(&head, received, head_len, body.len(), None, st)
        };

        let st = state_with(needed);
        let Ok((text, Some(share))) = take(&st) else {
            panic!("요청 메모리에 맞는 본문을 거절했습니다");
        };
        assert_eq!(text, body);
        assert_eq!(share.held(), needed);
        drop(share);

        let small = state_with(needed - 1);
        assert!(matches!(
            take(&small),
            Err(Halt::Refused("413 Payload Too Large", _))
        ));
        assert_eq!(small.requests.used(), 0);

        let other = Share::new(st.requests.clone());
        assert!(other.resize(0, request.len()));
        let before = control_error_count("request_budget");
        assert!(matches!(take(&st), Err(Halt::Overloaded)));
        assert!(control_error_count("request_budget") > before);
        drop(other);
        assert_eq!(
            st.requests.used(),
            0,
            "거절한 요청의 메모리를 놓지 않았습니다"
        );
    }

    #[test]
    /// A config fragment's share also pays for the most its parse can hold, whichever of its types
    /// it comes as. A zone's text pays only for itself: what its parse builds is the zone, which
    /// the zone budget counts.
    fn a_config_fragment_pays_for_its_parse() {
        let body = "cache_size = 4096\n";
        let parse: fn(&str) -> usize = |text| 7 * text.len();
        let st = AppState {
            controls: Arc::new(Controls {
                config_parse_memory: parse,
                ..Controls::noop()
            }),
            ..test_state("adm", "ro")
        };
        for (path, media, pays) in [
            ("/v1/config/validate", "text/plain", true),
            ("/v1/config/diff", "application/toml", true),
            ("/v1/config/apply", "text/plain; charset=utf-8", true),
            ("/v1/zones/example.test", "text/plain", false),
        ] {
            let request = format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {media}\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let head = Head {
                method: "POST".into(),
                target: path.into(),
                content_type: Some(media.into()),
                ..Head::default()
            };
            let received = paid(&st.requests, request.as_bytes());
            let head_len = request.len() - body.len();
            let Ok((_, Some(share))) = take_body(&head, received, head_len, body.len(), None, &st)
            else {
                panic!("{path}: 요청 메모리에 맞는 본문을 거절했습니다");
            };
            let parsed = if pays { parse(body) } else { 0 };
            assert_eq!(
                share.held(),
                request.len() + parsed,
                "{path}: 본문의 몫이 파싱에 치를 메모리와 맞지 않습니다"
            );
        }
    }

    #[test]
    /// What the memory for requests cannot hold beside the others waits, what it cannot hold at all
    /// is not sent, and the response to a change goes out either way.
    fn a_response_is_paid_for_like_a_request() {
        let st = state_with(1000);
        let Ok(Some(paid)) = pay_for_response(&st, "GET", "/v1/backup", 1000, None) else {
            panic!("요청 메모리에 맞는 응답을 거절했습니다");
        };
        assert_eq!(paid.held(), 1000);
        drop(paid);

        let other = Share::new(st.requests.clone());
        assert!(other.resize(0, 1000));
        let before = control_error_count("request_budget");
        let waits = pay_for_response(&st, "POST", "/v1/config/diff", 600, None);
        assert!(matches!(waits, Err(Halt::Overloaded)));
        assert!(control_error_count("request_budget") > before);
        let fits_alone = pay_for_response(&st, "GET", "/v1/backup", 1000, None);
        assert!(matches!(fits_alone, Err(Halt::Overloaded)));
        let change = pay_for_response(&st, "POST", "/v1/config/apply", 600, None);
        assert!(matches!(change, Ok(None)));
        drop(other);

        let before = control_error_count("response_too_large");
        let too_large = pay_for_response(&st, "GET", "/v1/backup", 1001, None);
        assert!(matches!(
            too_large,
            Err(Halt::Refused("500 Internal Server Error", _))
        ));
        assert!(control_error_count("response_too_large") > before);
        assert_eq!(st.requests.used(), 0, "응답이 메모리를 놓지 않았습니다");
    }

    #[test]
    /// A page built into the binary is sent from where it is, so it costs only the buffer of its
    /// first record. A built body pays for itself beside that buffer, and is not sent when the
    /// memory for requests cannot hold both.
    fn a_response_pays_for_the_memory_it_holds() {
        let budget = 2 * onetdns_tls::MAX_FRAGMENT;
        let st = AppState {
            requests: Arc::new(Budget::new(budget)),
            controls: Arc::new(Controls {
                export: Box::new(move || "x".repeat(budget)),
                ..Controls::noop()
            }),
            ..test_state("adm", "ro")
        };
        let page = exchange(&st, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{}", &page[..64]);
        assert!(page.len() > budget, "{}", page.len());

        let backup = exchange(
            &st,
            "GET /v1/backup HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n",
        );
        assert!(backup.starts_with("HTTP/1.1 500 "), "{}", &backup[..64]);
        assert_eq!(st.requests.used(), 0, "응답이 메모리를 놓지 않았습니다");

        let response = Response::new("200 OK", "text/html", "", &[b'x'; 1 << 20]);
        assert_eq!(response.held(), onetdns_tls::MAX_FRAGMENT);
        for body in [&b""[..], b"ok", &[b'x'; 1000]] {
            let response = Response::new("200 OK", "text/plain", "ETag: \"x\"\r\n", body);
            assert_eq!(response.held(), response.first.len(), "{}", body.len());
        }
    }

    #[test]
    /// A response may take all the memory for requests: the request it answers lets go of its own
    /// first.
    fn a_request_lets_go_of_its_memory_before_its_response() {
        let budget = 4 * onetdns_tls::MAX_FRAGMENT;
        let st = AppState {
            requests: Arc::new(Budget::new(budget)),
            controls: Arc::new(Controls {
                policy_simulate: Box::new(move |_| "x".repeat(budget - onetdns_tls::MAX_FRAGMENT)),
                ..Controls::noop()
            }),
            ..test_state("adm", "ro")
        };
        let response = exchange(
            &st,
            "POST /v1/policies/simulate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\
             Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(
            response.starts_with("HTTP/1.1 200 OK"),
            "{}",
            &response[..64]
        );
        assert_eq!(st.requests.used(), 0);
    }
}
