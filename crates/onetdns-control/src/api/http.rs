//! HTTP/1.1 on a control connection: requests, cookies, and responses.

use std::borrow::Cow;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::memory::Share;
use onetdns_core::tcp::DeadlineTcp;

use super::admission::{AdmittedTcp, SharedTcp};
use super::auth::Auth;
use super::caller::{control_caller, Caller, HostRejection};
use super::controls::FilterApply;
use super::failures::record_control_error;
use super::login::{handle_auth, handle_login, handle_logout, handle_setup};
use super::precondition::IfMatch;
use super::route::{refuse_unlisted_field, route};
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
    prefix: Vec<u8>,
    share: Option<Share>,
) -> std::io::Result<()> {
    let end = ConnectionEnd {
        drain: Some(shutdown),
        stop: Vec::new(),
    };
    handle_conn_inner(stream, st, &end, request_deadline, prefix, share)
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

/// Reads the request line and headers within limits, checks Host and Origin, reads the body,
/// authenticates, then routes. State-changing requests take the mutation lock, or concurrent
/// config applies overwrite each other. `share` pays for `prefix`, the bytes admission already
/// read, until the request is read past them.
pub(super) fn handle_conn_inner(
    stream: SharedTcp,
    st: &AppState,
    end: &ConnectionEnd,
    request_deadline: Instant,
    prefix: Vec<u8>,
    share: Option<Share>,
) -> std::io::Result<()> {
    let peer = stream.peer_addr().ok();
    let local_port = stream.local_addr()?.port();
    let mut deadline_stream = DeadlineTcp::new(
        AdmittedTcp::new(stream.clone(), prefix, share),
        request_deadline,
    );
    if let Some(drain) = &end.drain {
        deadline_stream = deadline_stream.drain_on(drain.clone());
    }
    for stop in &end.stop {
        deadline_stream = deadline_stream.stop_on(stop.clone());
    }
    let mut reader = BufReader::new(deadline_stream);
    let head = match read_head(&mut reader) {
        Ok(head) => head,
        Err(halt) => return halt.end(stream),
    };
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
    match accept(head, &mut reader, peer, local_port, stream.is_tls(), st) {
        Ok(request) => request.serve(stream, st, end),
        Err(halt) => halt.end(stream),
    }
}

/// How a connection ends before a handler answers it.
enum Halt {
    /// The client closed it without sending a request.
    Closed,
    /// The request is refused with this status and reason.
    Refused(&'static str, &'static str),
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
            Self::Failed(error) => Err(error),
        }
    }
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
}

/// Checks who sent the request, the size of its body, and its CSRF token, then reads the body.
fn accept<R: Read>(
    head: Head,
    reader: &mut R,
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
    if head.transfer_encoding {
        return bad_request("Transfer-Encoding requests are not supported");
    }
    let length = head.content_length.unwrap_or(0);
    if length > st.max_body {
        record_control_error("body_too_large", peer, length);
        return Err(Halt::Refused(
            "413 Payload Too Large",
            "Request body is too large",
        ));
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
    let body = read_body(&head, reader, length, peer)?;
    Ok(Request {
        head,
        caller,
        sessions,
        session,
        body,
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

/// Reads a body of `length` bytes once its content type is one the path takes.
fn read_body<R: Read>(
    head: &Head,
    reader: &mut R,
    length: usize,
    peer: Option<SocketAddr>,
) -> Result<String, Halt> {
    if length > 0 && !content_type_allowed(&head.method, head.path(), head.content_type.as_deref())
    {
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
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body)?;
    String::from_utf8(body).or_else(|_| bad_request("Request body must be valid UTF-8"))
}

impl Request {
    /// Hands the request to the handler for its path.
    fn serve(&self, stream: SharedTcp, st: &AppState, end: &ConnectionEnd) -> std::io::Result<()> {
        let Self {
            head,
            caller,
            sessions,
            session,
            body,
        } = self;
        let auth = head.authorization();
        let (method, path) = (head.method.as_str(), head.path());
        // Setup and sign-in come before any session, so `route` never sees their bodies.
        if matches!((method, path), ("POST", "/v1/setup" | "/v1/login")) {
            if let Some((status, ctype, text)) = refuse_unlisted_field(method, path, body) {
                return write_simple(stream, status, ctype, "", text.as_bytes());
            }
        }
        match (method, path) {
            ("POST", "/v1/setup") => handle_setup(stream, body, caller, st),
            ("POST", "/v1/login") => handle_login(stream, body, caller, st),
            ("POST", "/v1/logout") => handle_logout(stream, sessions, caller, st),
            ("GET", "/v1/auth") => handle_auth(stream, auth, session, caller, st),
            ("GET", "/v1/dashboard/ws") => {
                handle_dashboard_websocket(stream, auth, session, &head.websocket, caller, st, end)
            }
            _ => {
                let answer = route(&head.method, &head.target, auth, session, body, caller, st);
                let etag = answer
                    .etag
                    .map(|tag| format!("ETag: \"{tag}\"\r\n"))
                    .unwrap_or_default();
                write_simple(stream, answer.status, answer.ctype, &etag, &answer.body)
            }
        }
    }
}

/// Refusing content types a browser can send without a preflight is the CSRF defense.
fn content_type_allowed(method: &str, path: &str, value: Option<&str>) -> bool {
    if matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return true;
    }
    let Some(raw) = value else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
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
    if matches!(
        path,
        "/v1/config/validate" | "/v1/config/diff" | "/v1/config/apply"
    ) {
        return matches!(media_type, "text/plain" | "application/toml");
    }
    media_type == "application/json"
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

/// Without a charset, text responses may be read as ISO-8859-1 and Korean bodies break. JSON is
/// UTF-8 by spec, so it gets none.
fn with_charset(ctype: &str) -> Cow<'_, str> {
    if ctype.starts_with("text/") && !ctype.to_ascii_lowercase().contains("charset=") {
        Cow::Owned(format!("{ctype}; charset=utf-8"))
    } else {
        Cow::Borrowed(ctype)
    }
}

/// Head and body go out in one write, so over TLS a short response is one record.
pub(super) fn write_simple(
    mut stream: SharedTcp,
    status: &str,
    ctype: &str,
    extra: &str,
    body: impl AsRef<[u8]>,
) -> std::io::Result<()> {
    let body = body.as_ref();
    let ctype = with_charset(ctype);
    let mut response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{}{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        control_security_headers(),
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    stream.set_write_deadline(Instant::now() + Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS));
    stream.write_all(&response)?;
    stream.flush()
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

    use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

    use crate::api::auth::{Role, UserCred};
    use crate::api::failures::control_error_count;
    use crate::api::route::status_code;
    use crate::api::testing::{
        exchange, handle_conn, hash_eventually, login_eventually, raw_control_request, test_state,
        TEST_MAX_BODY,
    };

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
        assert_eq!(with_charset("text/plain"), "text/plain; charset=utf-8");
        assert_eq!(
            with_charset("text/plain; version=0.0.4"),
            "text/plain; version=0.0.4; charset=utf-8"
        );
        assert_eq!(
            with_charset("text/html; charset=utf-8"),
            "text/html; charset=utf-8",
            "이미 밝혔으면 덧붙이지 않습니다"
        );
        assert_eq!(
            with_charset("application/json"),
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
        let oversized = format!(
            "POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            TEST_MAX_BODY + 1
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
}
