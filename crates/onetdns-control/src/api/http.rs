//! HTTP/1.1 on a control connection: requests, cookies, and responses.

use std::borrow::Cow;
use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::tcp::DeadlineTcp;

use super::admission::{AdmissionBytesGuard, AdmittedTcp, SharedTcp};
use super::auth::Auth;
use super::caller::{control_caller, Caller, HostRejection};
use super::controls::FilterApply;
use super::failures::record_control_error;
use super::login::{handle_auth, handle_login, handle_logout, handle_setup};
use super::route::route;
use super::serve::{ConnectionEnd, CONTROL_WRITE_TIMEOUT_SECS};
use super::websocket::handle_dashboard_websocket;
use super::AppState;

const MAX_REQUEST_LINE: usize = 8 * 1024;
const MAX_HEADER_LINE: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// The longest request head read: the request line, the header lines and the blank line, each
/// with its CRLF.
pub(super) const MAX_REQUEST_HEAD: usize = MAX_REQUEST_LINE + MAX_HEADER_BYTES;
const MAX_HEADERS: usize = 100;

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
    admission_bytes: Option<AdmissionBytesGuard>,
) -> std::io::Result<()> {
    let end = ConnectionEnd {
        drain: Some(shutdown),
        stop: Vec::new(),
    };
    handle_conn_inner(stream, st, &end, request_deadline, prefix, admission_bytes)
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
/// config applies overwrite each other.
pub(super) fn handle_conn_inner(
    stream: SharedTcp,
    st: &AppState,
    end: &ConnectionEnd,
    request_deadline: Instant,
    prefix: Vec<u8>,
    admission_bytes: Option<AdmissionBytesGuard>,
) -> std::io::Result<()> {
    let peer = stream.peer_addr().ok();
    let local_port = stream.local_addr()?.port();
    let mut deadline_stream = DeadlineTcp::new(
        AdmittedTcp::new(stream.clone(), prefix, admission_bytes),
        request_deadline,
    );
    if let Some(drain) = &end.drain {
        deadline_stream = deadline_stream.drain_on(drain.clone());
    }
    for stop in &end.stop {
        deadline_stream = deadline_stream.stop_on(stop.clone());
    }
    let mut reader = BufReader::new(deadline_stream);

    let mut line = String::new();
    if read_bounded_line(&mut reader, &mut line, MAX_REQUEST_LINE)? == 0 {
        return Ok(());
    }
    if line.len() > MAX_REQUEST_LINE {
        return write_simple(
            stream,
            "414 URI Too Long",
            "text/plain",
            "",
            "Request target is too long",
        );
    }
    let Some(line) = http_line(&line) else {
        return write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            "",
            "HTTP request line must end with CRLF",
        );
    };
    let mut it = line.split(' ');
    let method = it.next().unwrap_or("").to_string();
    let target = it.next().unwrap_or("").to_string();
    let version = it.next().unwrap_or("");

    if method.is_empty()
        || target.is_empty()
        || !http_token(&method)
        || !target.starts_with('/')
        || !target
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#')
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || it.next().is_some()
    {
        return write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            "",
            "Malformed HTTP request line",
        );
    }
    // Routes match the path alone; with the query string, `/?x=1` and `/healthz?src=lb` would 404
    // or 401. Only the path goes to the audit log.
    let path = target
        .split_once('?')
        .map_or(target.as_str(), |(path, _)| path)
        .to_string();
    let mut content_length: Option<usize> = None;
    let mut content_type: Option<String> = None;
    let mut auth = String::new();
    let mut cookie = String::new();
    let mut csrf = String::new();
    let mut background = false;
    let mut ws_upgrade = String::new();
    let mut ws_connection = String::new();
    let mut ws_key = String::new();
    let mut ws_version = String::new();
    let mut ws_protocols = String::new();
    let mut auth_seen = false;
    let mut csrf_seen = false;
    let mut host: Option<String> = None;
    let mut origin: Option<String> = None;
    let mut forwarded_for = String::new();
    let mut filter_apply = FilterApply::Wait;
    let mut header_bytes = 0usize;
    let mut header_count = 0usize;
    let mut has_transfer_encoding = false;
    loop {
        let mut h = String::new();
        if read_bounded_line(&mut reader, &mut h, MAX_HEADER_LINE)? == 0 {
            return write_simple(
                stream,
                "400 Bad Request",
                "text/plain",
                "",
                "HTTP headers were not fully received",
            );
        }
        header_bytes = header_bytes.saturating_add(h.len());
        header_count = header_count.saturating_add(1);
        if h.len() > MAX_HEADER_LINE
            || header_bytes > MAX_HEADER_BYTES
            || header_count > MAX_HEADERS
        {
            return write_simple(
                stream,
                "431 Request Header Fields Too Large",
                "text/plain",
                "",
                "HTTP headers exceed the size or count limit",
            );
        }
        let Some(t) = http_line(&h) else {
            return write_simple(
                stream,
                "400 Bad Request",
                "text/plain",
                "",
                "HTTP header line must end with CRLF",
            );
        };
        if t.is_empty() {
            break;
        }
        if t.starts_with(' ') || t.starts_with('\t') {
            return write_simple(
                stream,
                "400 Bad Request",
                "text/plain",
                "",
                "Folded HTTP headers are not allowed",
            );
        }
        let Some((name, val)) = t.split_once(':') else {
            return write_simple(
                stream,
                "400 Bad Request",
                "text/plain",
                "",
                "Malformed HTTP header",
            );
        };
        if !http_token(name) || !http_field_value(val) {
            return write_simple(
                stream,
                "400 Bad Request",
                "text/plain",
                "",
                "HTTP header name or value contains a disallowed character",
            );
        }
        let val = val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return write_simple(
                    stream,
                    "400 Bad Request",
                    "text/plain",
                    "",
                    "Content-Length header sent more than once",
                );
            }
            if val.is_empty() || !val.bytes().all(|byte| byte.is_ascii_digit()) {
                return write_simple(
                    stream,
                    "400 Bad Request",
                    "text/plain",
                    "",
                    "Invalid Content-Length header",
                );
            }
            content_length = Some(match val.parse::<usize>() {
                Ok(value) => value,
                Err(_) => {
                    return write_simple(
                        stream,
                        "400 Bad Request",
                        "text/plain",
                        "",
                        "Invalid Content-Length header",
                    )
                }
            });
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return write_simple(
                    stream,
                    "400 Bad Request",
                    "text/plain",
                    "",
                    "Content-Type header sent more than once",
                );
            }
            content_type = Some(val.to_ascii_lowercase());
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        } else if name.eq_ignore_ascii_case("host") {
            if host.is_some() {
                return write_simple(
                    stream,
                    "400 Bad Request",
                    "text/plain",
                    "",
                    "Host header sent more than once",
                );
            }
            host = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("origin") {
            if origin.is_some() {
                return write_simple(
                    stream,
                    "400 Bad Request",
                    "text/plain",
                    "",
                    "Origin header sent more than once",
                );
            }
            origin = Some(val.to_string());
        } else if name.eq_ignore_ascii_case("x-forwarded-for") {
            if !forwarded_for.is_empty() {
                forwarded_for.push(',');
            }
            forwarded_for.push_str(val);
        } else if name.eq_ignore_ascii_case("prefer") {
            if prefers_respond_async(val) {
                filter_apply = FilterApply::Background;
            }
        } else if name.eq_ignore_ascii_case("authorization") {
            if auth_seen {
                return write_simple(
                    stream,
                    "400 Bad Request",
                    "text/plain",
                    "",
                    "Authorization header sent more than once",
                );
            }
            auth_seen = true;
            auth = val.to_string();
        } else if name.eq_ignore_ascii_case("cookie") {
            append_cookie_header(&mut cookie, val);
        } else if name.eq_ignore_ascii_case("x-onetdns-csrf") {
            if csrf_seen {
                return write_simple(
                    stream,
                    "400 Bad Request",
                    "text/plain",
                    "",
                    "CSRF header sent more than once",
                );
            }
            csrf_seen = true;
            csrf = val.to_string();
        } else if name.eq_ignore_ascii_case("x-onetdns-background") {
            background = val == "1";
        } else if name.eq_ignore_ascii_case("upgrade") {
            ws_upgrade = val.to_string();
        } else if name.eq_ignore_ascii_case("connection") {
            ws_connection = val.to_string();
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            ws_key = val.to_string();
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            ws_version = val.to_string();
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
            if !ws_protocols.is_empty() {
                ws_protocols.push(',');
            }
            ws_protocols.push_str(val);
        }
    }
    let Some(host) = host else {
        return write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            "",
            "Missing Host header",
        );
    };
    // The CA sends the domain being issued as Host. This read-only GET returns only values meant
    // to be public, so rebinding gains nothing and the Host check is skipped.
    if method == "GET" && path.starts_with("/.well-known/acme-challenge/") {
        let (status, content_type, body) =
            route(&method, &path, "", "", "", &Caller::direct(peer), st);
        return write_simple(stream, status, content_type, "", &body);
    }
    let mut caller = match control_caller(
        &st.proxy.load(),
        peer,
        local_port,
        &host,
        origin.as_deref(),
        &forwarded_for,
        stream.is_tls(),
    ) {
        Ok(caller) => caller,
        Err(HostRejection::Misdirected) => {
            record_control_error(
                "host_not_loopback",
                peer,
                "Management API called with a Host that is neither loopback nor a configured public address. This may be a DNS rebinding attempt",
            );
            return write_simple(
                stream,
                "421 Misdirected Request",
                "text/plain",
                "",
                "Management API Host must be localhost or a loopback address, or an address in control_public_origins reached over HTTPS or through control_trusted_proxies",
            );
        }
        Err(HostRejection::CrossOrigin) => {
            record_control_error("cross_origin", peer, "Cross-origin management request");
            return write_simple(
                stream,
                "403 Forbidden",
                "text/plain",
                "",
                "Cross-origin management requests are not allowed",
            );
        }
        Err(HostRejection::NotAllowed) => {
            record_control_error(
                "client_not_allowed",
                peer,
                "Management request from a client outside control_allow",
            );
            return write_simple(
                stream,
                "403 Forbidden",
                "text/plain",
                "",
                "This address may not use the management server",
            );
        }
    };
    caller.filter_apply = filter_apply;
    if has_transfer_encoding {
        return write_simple(
            stream,
            "400 Bad Request",
            "text/plain",
            "",
            "Transfer-Encoding requests are not supported",
        );
    }
    let content_length = content_length.unwrap_or(0);
    if content_length > st.max_body {
        record_control_error("body_too_large", peer, content_length);
        return write_simple(
            stream,
            "413 Payload Too Large",
            "text/plain",
            "",
            "Request body is too large",
        );
    }
    let session_candidates = cookie_values(&cookie, caller.session_cookie());

    let session = select_session_cookie(&session_candidates, &st.auth);
    let bearer = auth.strip_prefix("Bearer ").unwrap_or("");
    let mutating = !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS");
    if mutating && path != "/v1/login" && !session.is_empty() && bearer.is_empty() && csrf != "1" {
        record_control_error(
            "csrf_check",
            peer,
            "Cookie-authenticated write request has no CSRF token",
        );
        return write_simple(
            stream,
            "403 Forbidden",
            "text/plain",
            "",
            "CSRF check failed",
        );
    }
    // The dashboard marks the requests it makes on its own and opens its stream on its own. Counted
    // as activity, they would keep an unattended screen signed in until the absolute limit.
    if bearer.is_empty() && !background && path != "/v1/dashboard/ws" {
        st.auth.note_activity(&session);
    }

    if content_length > 0 && !content_type_allowed(&method, &path, content_type.as_deref()) {
        record_control_error(
            "content_type",
            peer,
            "Content-Type is missing or unsupported",
        );
        return write_simple(
            stream,
            "415 Unsupported Media Type",
            "text/plain",
            "",
            "Content-Type header is missing or unsupported",
        );
    }
    let mut body = vec![0u8; content_length];
    if !body.is_empty() {
        reader.read_exact(&mut body)?;
    }
    let body = match String::from_utf8(body) {
        Ok(body) => body,
        Err(_) => {
            return write_simple(
                stream,
                "400 Bad Request",
                "text/plain",
                "",
                "Request body must be valid UTF-8",
            )
        }
    };

    if method == "POST" && path == "/v1/setup" {
        return handle_setup(stream, &body, &caller, st);
    }
    if method == "POST" && path == "/v1/login" {
        return handle_login(stream, &body, &caller, st);
    }
    if method == "POST" && path == "/v1/logout" {
        return handle_logout(stream, &session_candidates, &caller, st);
    }
    if method == "GET" && path == "/v1/auth" {
        return handle_auth(stream, &auth, &session, &caller, st);
    }

    if method == "GET" && path == "/v1/dashboard/ws" {
        return handle_dashboard_websocket(
            stream,
            &auth,
            &session,
            &ws_upgrade,
            &ws_connection,
            &ws_key,
            &ws_version,
            &ws_protocols,
            &caller,
            st,
            end,
        );
    }

    let (status, ctype, resp) = route(&method, &target, &auth, &session, &body, &caller, st);
    write_simple(stream, status, ctype, "", &resp)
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

pub(super) fn write_simple(
    mut stream: SharedTcp,
    status: &str,
    ctype: &str,
    extra: &str,
    body: impl AsRef<[u8]>,
) -> std::io::Result<()> {
    let body = body.as_ref();
    let ctype = with_charset(ctype);
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\n{}{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        control_security_headers(),
        body.len()
    );
    stream.set_write_deadline(Instant::now() + Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS));
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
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

    use crate::api::auth::{LoginResult, Role, UserCred};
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
                let (stream, _) = listener.accept().expect("accept test connection");
                handle_conn(stream, &st).expect("handle test request");
            });

            let mut client = TcpStream::connect(addr).expect("connect test client");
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
        let LoginResult::Success(active, _, _) =
            login_eventually(&auth, "alice", "s3cret-passphrase")
        else {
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
        let LoginResult::Success(session, _, _) =
            login_eventually(st.auth.as_ref(), "alice", "s3cret-passphrase")
        else {
            panic!("login ok");
        };
        assert_eq!(
            st.auth.resolve("garbage", &session),
            None,
            "틀린 베어러 뒤에서 세션으로 인증됨"
        );
        assert_eq!(st.auth.resolve("", &session), Some(Role::Admin));
        let (with_wrong_bearer, _, _) = route(
            "POST",
            "/v1/cache/flush",
            "Bearer garbage",
            &session,
            "",
            &Caller::direct(None),
            &st,
        );
        assert_eq!(status_code(with_wrong_bearer), 401);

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
        let LoginResult::Success(session, _, _) =
            login_eventually(st.auth.as_ref(), "alice", "s3cret-passphrase")
        else {
            panic!("login ok");
        };
        let get = |path: &str, extra: &str| {
            format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Cookie: onetdns_session={session}\r\n\r\n"
            )
        };
        let signed_in = st.auth.idle_expiry_ms(&session).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));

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
