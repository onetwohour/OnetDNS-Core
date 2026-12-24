use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use onetdns_core::memory::Share;
use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::frame::{error_code, flags, frame_type};
use crate::hpack;
use crate::server::serve_shared_h1_with_deadline_reset;
use crate::server::testing::{
    answer, answered_on, barrier, doh_post_header_block, fixed_web, fixed_web_holding, get_block,
    h2_connect, open_stream, owned_headers, resets, response_headers, spawn_shared,
};
use crate::wire::send_frame;

#[test]
/// A page goes to the web server as HTTP/1.1 with cookies joined, and its response loses the
/// HTTP/1.1 connection headers. DNS on the same connection still works.
fn a_shared_listener_passes_other_requests_to_the_web_server() {
    let web = fixed_web(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 4\r\nConnection: close\r\n\r\npage"
            .to_vec(),
    );
    let (addr, server) = spawn_shared(web.clone());
    let mut client = h2_connect(addr);
    let page = get_block(
        "/",
        &[
            ("accept", "text/html"),
            ("cookie", "a=1"),
            ("cookie", "b=2"),
        ],
    );
    send_frame(
        &mut client,
        frame_type::HEADERS,
        flags::END_HEADERS | flags::END_STREAM,
        1,
        &page,
    )
    .unwrap();
    let query = vec![0x12, 0x34, 0x01, 0x00];
    open_stream(&mut client, 3, &doh_post_header_block());
    send_frame(&mut client, frame_type::DATA, flags::END_STREAM, 3, &query).unwrap();
    let frames = barrier(&mut client);

    assert_eq!(
        web.seen.lock().unwrap().as_slice(),
        [
            b"GET / HTTP/1.1\r\nhost: dns.test\r\naccept: text/html\r\ncookie: a=1; b=2\r\n\r\n"
                .to_vec()
        ],
        "웹 서버가 받은 요청이 다릅니다"
    );
    let headers = response_headers(&frames, 1);
    let values = |name: &[u8]| {
        headers
            .iter()
            .filter(|&(have, _)| have == name)
            .map(|(_, value)| value)
            .collect::<Vec<_>>()
    };
    assert_eq!(values(b":status"), [b"200".as_slice()]);
    assert_eq!(values(b"content-type"), [b"text/html".as_slice()]);
    assert_eq!(values(b"set-cookie"), [b"a=1".as_slice(), b"b=2"]);
    assert_eq!(values(b"content-length"), [b"4".as_slice()]);
    assert!(values(b"connection").is_empty(), "{headers:?}");
    assert_eq!(answered_on(&frames, 1), b"page");
    assert_eq!(
        answered_on(&frames, 3),
        query,
        "같은 연결의 DNS 질의를 웹 서버로 보냄"
    );
    drop(client);
    let _ = server.join();
}

#[test]
/// A web body grows in the memory for web requests as it arrives. One that memory cannot hold
/// resets its stream, and an answered request gives its memory back.
fn a_web_body_is_paid_for_as_it_arrives() {
    let web = fixed_web_holding(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(), 256);
    let (addr, server) = spawn_shared(web.clone());
    let mut client = h2_connect(addr);
    let post = |path| {
        hpack::encode_response(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "dns.test"),
            (":path", path),
            ("content-type", "application/json"),
        ])
    };
    open_stream(&mut client, 1, &post("/v1/login"));
    send_frame(&mut client, frame_type::DATA, flags::END_STREAM, 1, b"{}").unwrap();
    open_stream(&mut client, 3, &post("/v1/setup"));
    send_frame(&mut client, frame_type::DATA, 0, 3, &[b' '; 257]).unwrap();
    let frames = barrier(&mut client);

    assert_eq!(resets(&frames), [(3, error_code::CANCEL)]);
    let seen = web.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].starts_with(b"POST /v1/login "), "{seen:?}");
    assert_eq!(web.requests.used(), 0, "요청의 메모리를 놓지 않았습니다");
    drop(client);
    let _ = server.join();
}

#[test]
fn only_dns_queries_at_the_root_are_kept_from_the_web_server() {
    let dns =
        |method: &[u8], target: &[u8], media| serves_dns(method, target, media, "/dns-query", None);
    assert!(!dns(b"GET", b"/", None), "첫 화면을 DNS로 받음");
    assert!(dns(b"GET", b"/?dns=q80BAAABAAAAAAAA", None));
    assert!(!dns(b"GET", b"/?dns=", None));
    assert!(dns(b"POST", b"/", Some(Media::Dns)));
    assert!(!dns(b"POST", b"/", Some(Media::Other)));
    assert!(!dns(b"GET", b"/v1/status", None));
    assert!(!dns(b"GET", b"/healthz", None));
    assert!(dns(b"GET", b"/dns-query", None));
    assert!(dns(b"POST", b"/dns-query/phone", Some(Media::Dns)));
    assert!(dns(b"GET", ODOH_CONFIGS_PATH.as_bytes(), None));
    assert!(dns(b"POST", OHTTP_GATEWAY_PATH.as_bytes(), None));
}

#[test]
/// `:method` and `:path` go into the request line and must not break it; HTTP/2 header rules
/// still apply.
fn web_requests_keep_the_request_line_and_header_rules() {
    let base: [(&'static [u8], &'static [u8]); 3] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
    ];
    let with = |extra: &[(&'static [u8], &'static [u8])]| {
        let mut fields = base.to_vec();
        fields.extend_from_slice(extra);
        owned_headers(&fields)
    };
    assert_eq!(
        &*web_request(
            &with(&[
                (b":path", b"/v1/login"),
                (b"content-type", b"application/json")
            ]),
            paid(b"{}"),
            1 << 20
        )
        .unwrap(),
        b"POST /v1/login HTTP/1.1\r\nhost: dns.test\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}"
    );
    for (fields, why) in [
        (with(&[(b":path", b"/a b")]), "경로의 공백"),
        (with(&[(b":path", b"v1")]), "/로 시작하지 않는 경로"),
        (
            with(&[(b":path", b"/"), (b"connection", b"close")]),
            "연결 전용 헤더",
        ),
        (
            with(&[(b":path", b"/"), (b"Accept", b"*/*")]),
            "대문자 헤더 이름",
        ),
        (
            with(&[(b":path", b"/"), (b"content-length", b"5")]),
            "본문과 다른 content-length",
        ),
        (
            with(&[(b":path", b"/"), (b"host", b"other.test")]),
            ":authority와 다른 host",
        ),
    ] {
        assert_eq!(
            web_request(&fields, paid(b""), 1 << 20).err(),
            Some(STATUS_BAD_REQUEST),
            "{why}"
        );
    }
    assert_eq!(
        web_request(
            &with(&[(b":path", b"/"), (b"content-length", b"9")]),
            paid(b"123456789"),
            8
        )
        .err(),
        Some(STATUS_BAD_REQUEST),
        "요청 메모리보다 길다고 밝힌 본문"
    );
}

/// `bytes` in a buffer that a budget of its own pays for.
fn paid(bytes: &[u8]) -> Buffer {
    let mut body = Buffer::new(Share::new(Arc::new(Budget::new(1 << 20))));
    assert!(body.extend(bytes, bytes.len()));
    body
}

#[test]
/// The head goes in front of the body in the buffer that pays for it. A request the memory for web
/// requests cannot hold even alone is too large; one it cannot hold beside the others waits.
fn a_web_request_is_built_in_the_memory_of_its_body() {
    let login = owned_headers(&[
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/v1/login"),
    ]);
    let head = b"POST /v1/login HTTP/1.1\r\nhost: dns.test\r\ncontent-length: 2\r\n\r\n".len();
    let budget = Arc::new(Budget::new(head + 2));
    let body = |budget: &Arc<Budget>| {
        let mut body = Buffer::new(Share::new(budget.clone()));
        assert!(body.extend(b"{}", 2));
        body
    };

    let request = web_request(&login, body(&budget), head + 2).unwrap();
    assert!(request.ends_with(b"\r\n\r\n{}"), "{request:?}");
    assert_eq!(
        budget.used(),
        head + 2,
        "본문 버퍼 밖에 요청을 만들었습니다"
    );
    drop(request);

    assert_eq!(
        web_request(&login, body(&budget), head + 1).err(),
        Some(STATUS_PAYLOAD_TOO_LARGE)
    );
    let other = Share::new(budget.clone());
    assert!(other.resize(0, head));
    assert_eq!(
        web_request(&login, body(&budget), head + 2).err(),
        Some(STATUS_SERVICE_UNAVAILABLE),
        "다른 요청이 쥔 메모리를 기다려야 하는 요청을 거절하지 않았습니다"
    );
    drop(other);
    assert_eq!(budget.used(), 0, "거절한 요청의 메모리를 놓지 않았습니다");
}

#[test]
fn web_replies_that_cannot_pass_as_they_are_become_502() {
    assert!(web_reply(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").is_none());
    assert!(web_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab").is_none());
    assert!(web_reply(b"HTTP/1.1 200 OK\r\nX-Bad: a\nb\r\n\r\n").is_none());
    assert!(web_reply(b"").is_none());
    let reply = web_reply(b"HTTP/1.1 404 Not Found\r\nKeep-Alive: 5\r\n\r\n").unwrap();
    assert_eq!(reply.status, "404");
    assert!(reply.fields.is_empty());
}

/// One HTTP/1.1 connection on a shared listener whose web server reads heads up to `web_head`:
/// the request handed to the web server, or else the response.
fn serve_shared_h1(request: &[u8], web_head: usize) -> (Option<Vec<u8>>, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        serve_shared_h1_with_deadline_reset(
            &mut stream,
            "/dns-query",
            |query: &[u8], _: Option<&str>| answer(query.to_vec()),
            |_| {},
            None,
            None,
            web_head,
        )
        .unwrap()
    });
    let mut client = deadline_connect(addr);
    client.write_all(request).unwrap();
    let handed = server.join().unwrap();
    let mut response = Vec::new();
    if handed.is_none() {
        let _ = client.read_to_end(&mut response);
    }
    (handed, response)
}

#[test]
/// HTTP/1.1 is routed by its first request; a non-DNS request is returned unanswered.
fn a_shared_http1_connection_goes_to_the_web_server_on_its_first_request() {
    let page: &[u8] = b"POST /v1/login HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    let (handed, _) = serve_shared_h1(page, 1024);
    assert_eq!(handed.as_deref(), Some(page));
    let (handed, response) = serve_shared_h1(
        b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 2\r\n\r\nqq",
        1024,
    );
    assert_eq!(handed, None, "DNS 질의를 웹 서버로 넘김");
    assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
    assert!(response.ends_with(b"qq"));
}

#[test]
/// Before routing, a head is bounded by what the web server reads, larger or smaller than DoH's.
fn a_shared_http1_head_may_be_as_long_as_the_web_server_reads() {
    let head = |len: usize| {
        let mut head = b"GET / HTTP/1.1\r\nHost: dns.test\r\nX-Fill: ".to_vec();
        head.resize(len - b"\r\n\r\n".len(), b'a');
        head.extend_from_slice(b"\r\n\r\n");
        head
    };
    for web_head in [4 * 1024, 64 * 1024] {
        let (handed, _) = serve_shared_h1(&head(web_head), web_head);
        assert_eq!(handed.map(|request| request.len()), Some(web_head));
        let (handed, response) = serve_shared_h1(&head(web_head + 1), web_head);
        assert_eq!(handed, None, "웹 서버가 읽지 않을 헤드를 넘김");
        assert!(response.starts_with(b"HTTP/1.1 431"), "{response:?}");
    }
}
