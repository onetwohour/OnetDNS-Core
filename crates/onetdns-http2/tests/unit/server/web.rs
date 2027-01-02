use super::*;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::frame::{error_code, flags, frame_type};
use crate::hpack;
use crate::server::testing::{
    answer, answered_on, barrier, doh_post_header_block, fixed_web, fixed_web_taking, get_block,
    h2_connect, h2_connect_with, initial_window, open_stream, owned_headers, resets,
    response_headers, spawn_shared,
};
use crate::server::TestServer;
use crate::testing::send_frame;

#[test]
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

    let page: [(&[u8], &[u8]); 7] = [
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"dns.test"),
        (b":path", b"/"),
        (b"accept", b"text/html"),
        (b"cookie", b"a=1"),
        (b"cookie", b"b=2"),
    ];
    assert_eq!(
        *web.seen.lock().unwrap(),
        [(owned_headers(&page), Vec::new())],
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

fn json_post(path: &str) -> Vec<u8> {
    hpack::encode_response(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", path),
        ("content-type", "application/json"),
    ])
}

#[test]
fn a_web_body_is_refused_as_soon_as_it_outgrows_its_limit() {
    let web = fixed_web_taking(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(), 256);
    let (addr, server) = spawn_shared(web.clone());
    let mut client = h2_connect(addr);
    open_stream(&mut client, 1, &json_post("/v1/login"));
    send_frame(&mut client, frame_type::DATA, flags::END_STREAM, 1, b"{}").unwrap();
    open_stream(&mut client, 3, &json_post("/v1/setup"));
    send_frame(&mut client, frame_type::DATA, 0, 3, &[b' '; 257]).unwrap();
    let frames = barrier(&mut client);

    assert_eq!(
        response_headers(&frames, 3).get(b":status"),
        Some(b"413".as_slice())
    );
    assert_eq!(answered_on(&frames, 3), b"large");
    assert_eq!(resets(&frames), [(3, error_code::NO_ERROR)]);
    let position = |kind| {
        frames
            .iter()
            .position(|(h, _)| h.stream_id == 3 && h.frame_type == kind)
            .unwrap()
    };
    assert!(
        position(frame_type::DATA) < position(frame_type::RST_STREAM),
        "응답을 끝내기 전에 업로드를 멈추게 했습니다"
    );
    assert!(
        !frames
            .iter()
            .any(|(h, _)| h.frame_type == frame_type::WINDOW_UPDATE && h.stream_id == 3),
        "거절한 스트림에 수신 창을 돌려주었습니다"
    );
    let seen = web.seen.lock().unwrap().clone();
    let [(headers, body)] = &seen[..] else {
        panic!("{seen:?}");
    };
    assert_eq!(headers.get(b":path"), Some(b"/v1/login".as_slice()));
    assert_eq!(body, b"{}");
    assert!(web.is_idle(), "거절한 요청을 놓지 않았습니다");
    drop(client);
    let _ = server.join();
}

#[test]
fn a_refusal_waiting_for_its_window_drops_the_body_still_arriving() {
    let web = fixed_web_taking(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(), 128);
    let (addr, server) = spawn_shared(web.clone());
    let mut client = h2_connect_with(addr, &initial_window(0));
    let mut waiting = Vec::new();
    for (sid, rest, flags) in [
        (3, b"still uploading".as_slice(), 0),
        (5, b"and the end".as_slice(), flags::END_STREAM),
    ] {
        open_stream(&mut client, sid, &json_post("/v1/setup"));
        send_frame(&mut client, frame_type::DATA, 0, sid, &[b' '; 129]).unwrap();
        let refused = barrier(&mut client);
        assert_eq!(
            response_headers(&refused, sid).get(b":status"),
            Some(b"413".as_slice()),
            "대조군이 무효입니다. 본문의 첫 프레임에서 거절하지 않았습니다"
        );
        send_frame(&mut client, frame_type::DATA, flags, sid, rest).unwrap();
        waiting.extend(refused);
    }
    waiting.extend(barrier(&mut client));

    assert!(
        resets(&waiting).is_empty(),
        "창을 기다리는 거절 응답의 스트림을 끊었습니다: {:?}",
        resets(&waiting)
    );
    assert!(
        web.is_idle(),
        "거절한 요청을 응답을 보내기 전에 놓지 않았습니다"
    );

    for sid in [3, 5] {
        send_frame(
            &mut client,
            frame_type::WINDOW_UPDATE,
            0,
            sid,
            &64u32.to_be_bytes(),
        )
        .unwrap();
    }
    let sent = barrier(&mut client);
    assert_eq!(answered_on(&sent, 3), b"large");
    assert_eq!(answered_on(&sent, 5), b"large");
    assert_eq!(
        resets(&sent),
        [(3, error_code::NO_ERROR)],
        "응답을 다 보낸 뒤에는 아직 오는 요청만 멈추게 해야 합니다"
    );
    drop(client);
    let _ = server.join();
}

#[test]
fn only_dns_queries_at_the_root_are_kept_from_the_web_server() {
    let dns =
        |method, target: &[u8], media| serves_dns(method, target, media, "/dns-query", |_| false);
    assert!(!dns(Method::Get, b"/", None), "첫 화면을 DNS로 받음");
    assert!(dns(Method::Get, b"/?dns=q80BAAABAAAAAAAA", None));
    assert!(!dns(Method::Get, b"/?dns=", None));
    assert!(dns(Method::Post, b"/", Some(Media::Dns)));
    assert!(!dns(Method::Post, b"/", Some(Media::Other)));
    assert!(!dns(Method::Get, b"/v1/status", None));
    assert!(!dns(Method::Get, b"/healthz", None));
    assert!(dns(Method::Get, b"/dns-query", None));
    assert!(dns(Method::Post, b"/dns-query/phone", Some(Media::Dns)));
    assert!(dns(Method::Get, ODOH_CONFIGS_PATH.as_bytes(), None));
    assert!(dns(Method::Post, OHTTP_GATEWAY_PATH.as_bytes(), None));
}

#[test]
fn a_malformed_request_never_reaches_the_web_server() {
    let malformed: [&[(&str, &str)]; 3] = [
        &[("connection", "close")],
        &[("Accept", "*/*")],
        &[("host", "other.test")],
    ];
    let web = fixed_web(Vec::new());
    let (addr, server) = spawn_shared(web.clone());
    let mut client = h2_connect(addr);
    for (extra, sid) in malformed.into_iter().zip([1, 3, 5]) {
        open_stream(&mut client, sid, &get_block("/", extra));
        let frames = barrier(&mut client);
        assert_eq!(
            response_headers(&frames, sid).get(b":status"),
            Some(b"400".as_slice()),
            "{extra:?}"
        );
    }
    assert_eq!(*web.seen.lock().unwrap(), []);
    drop(client);
    let _ = server.join();
}

#[test]
fn web_replies_that_cannot_pass_as_they_are_become_502() {
    assert!(web_reply(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").is_none());
    assert!(web_reply(b"HTTP/1.1 199 Interim\r\n\r\n").is_none());
    assert!(web_reply(b"HTTP/1.1 2:0 OK\r\n\r\n").is_none());
    assert!(web_reply(b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nab").is_none());
    assert!(web_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab").is_none());
    assert!(web_reply(b"HTTP/1.1 200 OK\r\nX-Bad: a\nb\r\n\r\n").is_none());
    assert!(web_reply(b"").is_none());
    let reply = web_reply(b"HTTP/1.1 404 Not Found\r\nKeep-Alive: 5\r\n\r\n").unwrap();
    assert_eq!(reply.status, "404");
    assert!(reply.fields.is_empty());
}

fn serve_shared_h1(request: &[u8]) -> (Option<Vec<u8>>, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        TestServer::new("/dns-query", |query: &[u8], _: Option<&str>| {
            answer(query.to_vec())
        })
        .web_by(&*fixed_web(Vec::new()))
        .h1(&mut stream)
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
fn a_shared_http1_connection_goes_to_the_web_server_on_its_first_request() {
    let page: &[u8] = b"POST /v1/login HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    let (handed, _) = serve_shared_h1(page);
    assert_eq!(handed.as_deref(), Some(page));
    let (handed, response) = serve_shared_h1(
        b"POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: 2\r\n\r\nqq",
    );
    assert_eq!(handed, None, "DNS 질의를 웹 서버로 넘김");
    assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
    assert!(response.ends_with(b"qq"));
}
