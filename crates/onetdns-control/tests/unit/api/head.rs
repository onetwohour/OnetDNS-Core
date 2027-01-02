use super::*;

use crate::api::testing::raw_control_request;

#[test]
fn ambiguous_http_syntax_is_rejected() {
    for request in [
        b"GET\t/v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET /v1/auth HTTP/1.1\nHost: localhost\r\n\r\n".as_slice(),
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
fn an_unknown_method_is_not_implemented() {
    let response = raw_control_request(b"TRACE /v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        response.starts_with("HTTP/1.1 501 Not Implemented"),
        "{response}"
    );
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
fn repeated_cookie_headers_are_combined() {
    let mut cookie = String::new();
    append_cookie_header(&mut cookie, "theme=dark");
    append_cookie_header(&mut cookie, "onetdns_session=token-a; lang=ko");

    assert_eq!(cookie, "theme=dark; onetdns_session=token-a; lang=ko");
    assert!(session_cookies(&cookie, "onetdns_session").eq(["token-a"]));
}

#[test]
fn every_session_cookie_of_a_name_is_seen() {
    let cookie = "onetdns_session=stale; onetdns_session=active; onetdns_session=active";
    assert!(session_cookies(cookie, "onetdns_session").eq(["stale", "active", "active"]));
}

#[test]
fn a_long_head_is_read_like_a_short_one() {
    let status = |request: &[u8]| {
        let response = raw_control_request(request);
        response.lines().next().unwrap_or_default().to_string()
    };
    let mut long = b"GET /v1/auth?".to_vec();
    long.resize(100_000, b'q');
    long.extend_from_slice(b" HTTP/1.1\r\nHost: localhost\r\n");
    for _ in 0..1000 {
        long.extend_from_slice(b"X-Fill: a\r\n");
    }
    long.extend_from_slice(b"\r\n");
    assert_eq!(
        status(&long),
        status(b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        "긴 헤드를 받지 않았습니다"
    );
}

fn refusal(text: &[u8]) -> Option<(&'static str, &'static str)> {
    match Head::parse(text) {
        Err(Halt::Refused(status, reason)) => Some((status, reason)),
        Err(Halt::Overloaded) => panic!("메모리를 쓰지 않는 단계입니다"),
        Ok(_) => None,
    }
}

#[test]
fn a_request_line_outside_the_grammar_is_refused() {
    for line in [
        "GET / HTTP/1.1",
        "GET /a?b=%20 HTTP/1.0",
        "DELETE /a HTTP/1.1",
    ] {
        let text = format!("{line}\r\nHost: localhost\r\n\r\n");
        assert_eq!(refusal(text.as_bytes()), None, "{line}");
    }
    for line in [
        "GET / HTTP/2.0",
        "GET / HTTP/1.1 more",
        "GET /",
        "G(T / HTTP/1.1",
        " / HTTP/1.1",
        "GET v1/auth HTTP/1.1",
        "GET http://localhost/ HTTP/1.1",
        "GET * HTTP/1.1",
        "GET /a#b HTTP/1.1",
        "GET /a\tb HTTP/1.1",
        "GET /a\u{7f}b HTTP/1.1",
        "GET /\u{e9} HTTP/1.1",
    ] {
        let text = format!("{line}\r\nHost: localhost\r\n\r\n");
        let expected = ("400 Bad Request", "Malformed HTTP request line");
        assert_eq!(refusal(text.as_bytes()), Some(expected), "{line}");
    }
    assert_eq!(
        refusal(b"get / HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        Some(("501 Not Implemented", "Unsupported HTTP method"))
    );
}

#[test]
fn a_header_line_outside_the_grammar_is_refused() {
    let disallowed = "HTTP header name or value contains a disallowed character";
    for (lines, reason) in [
        ("", "Missing Host header"),
        ("Host localhost\r\n", "Malformed HTTP header"),
        (
            "Host: localhost\r\n folded: 1\r\n",
            "Folded HTTP headers are not allowed",
        ),
        (
            "Host: localhost\r\n\tfolded: 1\r\n",
            "Folded HTTP headers are not allowed",
        ),
        ("Host : localhost\r\n", disallowed),
        (": localhost\r\n", disallowed),
        ("Host: local\u{7f}host\r\n", disallowed),
        ("Host: local\0host\r\n", disallowed),
        ("Content-Length: +1\r\n", "Invalid Content-Length header"),
        ("Content-Length: \r\n", "Invalid Content-Length header"),
        (
            "Content-Length: 99999999999999999999\r\n",
            "Invalid Content-Length header",
        ),
        (
            "Host: localhost\nOrigin: x\r\n",
            "HTTP header line must end with CRLF",
        ),
    ] {
        let text = format!("GET / HTTP/1.1\r\n{lines}\r\n");
        let expected = ("400 Bad Request", reason);
        assert_eq!(refusal(text.as_bytes()), Some(expected), "{lines:?}");
    }
    assert_eq!(
        refusal(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: \xff\r\n\r\n"),
        Some(("400 Bad Request", "HTTP head is not UTF-8"))
    );
}

#[test]
fn a_field_that_means_one_thing_may_come_once() {
    for (line, reason) in [
        (
            "Content-Length: 0",
            "Content-Length header sent more than once",
        ),
        (
            "Content-Type: text/plain",
            "Content-Type header sent more than once",
        ),
        ("Host: localhost", "Host header sent more than once"),
        (
            "Origin: http://localhost",
            "Origin header sent more than once",
        ),
        ("If-Match: *", "If-Match header sent more than once"),
        (
            "Authorization: Bearer adm",
            "Authorization header sent more than once",
        ),
        ("X-OnetDNS-CSRF: 1", "CSRF header sent more than once"),
    ] {
        let text = format!("GET / HTTP/1.1\r\n{line}\r\n{line}\r\nHost: localhost\r\n\r\n");
        let expected = ("400 Bad Request", reason);
        assert_eq!(refusal(text.as_bytes()), Some(expected), "{line}");
    }
}

#[test]
fn a_field_counts_only_with_the_value_that_means_it() {
    let head = |lines: &str| {
        let text = format!("POST /v1/login?next=x HTTP/1.1\r\nHost: localhost\r\n{lines}\r\n");
        Head::parse(text.as_bytes()).ok().unwrap()
    };
    assert!(head("X-OnetDNS-Background: 1\r\n").background);
    assert!(!head("X-OnetDNS-Background: 0\r\n").background);
    assert!(head("If-None-Match: *\r\n").create_only);
    assert!(!head("If-None-Match: \"a\"\r\n").create_only);
    assert!(head("Transfer-Encoding: chunked\r\n").transfer_encoding);
    let forwarded = head("X-Forwarded-For: 192.0.2.1\r\nx-forwarded-for: 192.0.2.2\r\n");
    assert_eq!(forwarded.forwarded_for, "192.0.2.1,192.0.2.2");
    assert!(head("").opens_session());
}
