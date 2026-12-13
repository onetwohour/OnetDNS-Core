use super::*;
use std::net::TcpListener;
use std::thread;

use crate::server::testing::{answer, base64url_encode, h1_request};
use crate::testutil::deadline_accept;

fn run_h1(get: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        serve_doh_h1(&mut s, "/dns-query", |q, _id| {
            let mut r = q.to_vec();
            r.reverse();
            answer(r)
        })
        .ok();
    });

    let query = vec![0xABu8, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00];
    let raw = if get {
        let b64 = base64url_encode(&query);
        format!("GET /dns-query?dns={b64} HTTP/1.1\r\nHost: dns.test\r\nAccept: application/dns-message\r\n\r\n")
            .into_bytes()
    } else {
        let mut v = format!(
            "POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            query.len()
        )
        .into_bytes();
        v.extend_from_slice(&query);
        v
    };
    let resp = h1_request(addr, &raw);
    let split = find_sub(&resp, b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&resp[..split]).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "200 응답: {head}");
    let body = &resp[split + 4..];
    let mut expected = query.clone();
    expected.reverse();
    assert_eq!(body, &expected[..]);
    drop(server);
}

#[test]
fn doh_h1_post_roundtrip() {
    run_h1(false);
}

#[test]
fn doh_h1_get_roundtrip() {
    run_h1(true);
}

#[test]
fn doh_h1_rejects_bad_path() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        serve_doh_h1(&mut s, "/dns-query", |_q, _id| answer(vec![1, 2, 3])).ok();
    });
    let resp = h1_request(addr, b"GET /wrong HTTP/1.1\r\nHost: x\r\n\r\n");
    let head = std::str::from_utf8(&resp).unwrap();
    assert!(head.starts_with("HTTP/1.1 404"), "404: {head}");
    drop(server);
}

#[test]
/// A client given only the server's host name asks at `/`.
fn doh_h1_answers_at_the_root() {
    let status = h1_status(
        b"POST / HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns"
            .to_vec(),
    );
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
}

fn h1_status(raw: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh_h1(&mut stream, "/dns-query", |query, _| answer(query.to_vec())).ok();
    });
    let response = h1_request(addr, &raw);
    server.join().unwrap();
    String::from_utf8(response).unwrap()
}

#[test]
/// RFC 9110 requires Allow on a 405; without it the client cannot know which method to retry
/// with.
fn method_not_allowed_lists_the_methods_we_take() {
    let put = b"PUT /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
    let response = h1_status(put.to_vec());
    assert!(response.starts_with("HTTP/1.1 405"), "{response:?}");
    assert!(
        response.to_ascii_lowercase().contains("allow: get, post"),
        "405 에 Allow 가 없습니다: {response:?}"
    );
}

#[test]
/// Accepting one would let a single request be read as two.
fn doh_h1_rejects_malformed_or_ambiguous_requests() {
    let no_type = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Length: 3\r\n\r\ndns";
    let status = h1_status(no_type.to_vec());
    assert!(status.starts_with("HTTP/1.1 415"), "{status:?}");

    let bad_line = b"POST /dns-query HTTP/1.1 extra\r\nHost: dns.test\r\n\r\n";
    assert!(h1_status(bad_line.to_vec()).starts_with("HTTP/1.1 400"));

    let malformed_header = b"GET /dns-query?dns=ZG5z HTTP/1.1\r\nHost dns.test\r\n\r\n";
    assert!(h1_status(malformed_header.to_vec()).starts_with("HTTP/1.1 400"));

    let get_body =
        b"GET /dns-query?dns=ZG5z HTTP/1.1\r\nHost: dns.test\r\nContent-Length: 1\r\n\r\nx";
    assert!(h1_status(get_body.to_vec()).starts_with("HTTP/1.1 400"));

    let signed_length = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: +3\r\n\r\ndns";
    assert!(h1_status(signed_length.to_vec()).starts_with("HTTP/1.1 400"));

    let control_in_value =
        b"GET /dns-query?dns=ZG5z HTTP/1.1\r\nHost: dns.test\r\nX-Test: a\0b\r\n\r\n";
    assert!(h1_status(control_in_value.to_vec()).starts_with("HTTP/1.1 400"));

    let mut oversized = b"GET /dns-query?dns=ZG5z HTTP/1.1\r\nHost: dns.test\r\nX-Fill: ".to_vec();
    oversized.extend(std::iter::repeat_n(b'a', MAX_H1_HEADERS));
    oversized.extend_from_slice(b"\r\n\r\n");
    assert!(h1_status(oversized).starts_with("HTTP/1.1 431"));
}

#[test]
/// RFC 8484 has DoH clients read status codes like any HTTP client. A 5xx means a server fault:
/// the client resends to the same server, and server error metrics fill with request errors. An
/// unreadable body is a request error.
fn doh_body_rejections_are_client_errors_not_server_errors() {
    /// Sends one request and returns only the status line.
    fn status_for(reply: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut s = deadline_accept(&listener);
            serve_doh_h1(&mut s, "/dns-query", move |_q, _id| Err(reply)).ok();
        });
        let raw = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
        let resp = String::from_utf8_lossy(&h1_request(addr, raw)).to_string();
        server.join().unwrap();
        resp.lines().next().unwrap_or_default().to_string()
    }

    assert!(
        status_for("400").contains(" 400 "),
        "읽지 못한 본문은 요청 잘못이므로 4xx 여야 합니다: {}",
        status_for("400")
    );
    assert!(
        status_for("403").contains(" 403 "),
        "신원이 어긋난 것은 403 이어야 합니다: {}",
        status_for("403")
    );
    assert!(
        status_for("502").contains(" 502 "),
        "답을 만들지 못한 것만 5xx 입니다: {}",
        status_for("502")
    );
}

#[test]
/// A 5xx instead would make the client resend the query; no status line may go out.
fn withheld_answers_end_the_connection_without_a_response() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh_h1(&mut stream, "/dns-query", |_, _| Ok(None))
    });
    let raw = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
    let response = h1_request(addr, raw);
    assert!(
        matches!(server.join().unwrap(), Ok(())),
        "답하지 않기로 한 것을 HTTP/1.1 연결 오류로 끝냈습니다"
    );
    assert!(
        response.is_empty(),
        "답하지 않기로 한 요청에 HTTP/1.1 응답을 보냈습니다: {}",
        String::from_utf8_lossy(&response)
    );
}

#[test]
/// RFC 8484 requires explicit freshness no longer than the minimum TTL of the answer section.
fn doh_responses_declare_their_freshness() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        serve_doh_h1(&mut s, "/dns-query", |_q, _id| {
            Ok(Some(DohAnswer {
                body: vec![1, 2, 3],
                max_age: 137,
            }))
        })
        .ok();
    });
    let raw = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
    let resp = String::from_utf8_lossy(&h1_request(addr, raw)).to_ascii_lowercase();
    server.join().unwrap();
    assert!(
        resp.contains("cache-control: private, max-age=137"),
        "HTTP/1.1 응답이 공유 캐시를 막고 신선도를 알려야 합니다: {resp}"
    );
}

#[test]
fn doh_h1_caps_handler_response_to_dns_message_size() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_doh_h1(&mut stream, "/dns-query", |_, _| {
            answer(vec![0; MAX_H2_RESPONSE + 1])
        })
        .ok();
    });
    let raw = b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 3\r\n\r\ndns";
    let response = h1_request(addr, raw);
    server.join().unwrap();
    assert!(response.starts_with(b"HTTP/1.1 502"));
}
