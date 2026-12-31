use super::*;
use std::net::{TcpListener, TcpStream};
use std::thread;

use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::frame::{error_code, flags, frame_type};
use crate::hpack::{self, Decoder};
use crate::server::testing::{
    answer, barrier, h1_request, h2_connect, h2_exchange_on, open_stream, resets,
};
use crate::server::TestServer;
use crate::testing::{read_frame, send_frame};
use crate::wire::{strip_headers, strip_padding};
use crate::{AppResponse, Fields, H2Error, HttpReply, ObliviousMedia};

fn reversed(media: ObliviousMedia, message: &[u8]) -> HttpReply {
    HttpReply::sealed(media, message.iter().rev().copied().collect())
}

fn echo(request: Oblivious<'_>) -> AppResponse<'static> {
    AppResponse::Http(match request {
        Oblivious::OdohConfigs => HttpReply::odoh_configs(b"configs".to_vec()),
        Oblivious::OhttpKeys => HttpReply::ohttp_keys(b"keys".to_vec()),
        Oblivious::Odoh(b"unknown") => return AppResponse::Status("401"),
        Oblivious::Ohttp(b"unknown") => return AppResponse::Status("422"),
        Oblivious::Odoh(b"unanswered") | Oblivious::Ohttp(b"unanswered") => {
            return AppResponse::Reset
        }
        Oblivious::Odoh(message) => reversed(ObliviousMedia::Odoh, message),
        Oblivious::Ohttp(message) => reversed(ObliviousMedia::Ohttp, message),
        Oblivious::OdohProxied {
            host,
            path,
            message,
        } => match &*host {
            "denied.example" => HttpReply::proxy_error("403", "http_request_denied"),
            "down.example" => HttpReply::proxy_error("502", "connection_refused"),
            "rotated.example" => HttpReply::received_status(401),
            _ => {
                let echoed = [format!("{host} {path} ").as_bytes(), message].concat();
                HttpReply::sealed(ObliviousMedia::Odoh, echoed)
            }
        },
        Oblivious::OhttpRelayed {
            path: b"/relay",
            message,
        } => match message {
            b"refused" => HttpReply::received_status(503),
            b"denied" => HttpReply::proxy_error("403", "http_request_denied"),
            _ => reversed(ObliviousMedia::Ohttp, message),
        },
        Oblivious::OhttpRelayed { .. } => return AppResponse::Status("404"),
    })
}

fn h1_serve(raw: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        TestServer::new("/dns-query", |q, _| answer(q.to_vec()))
            .oblivious_by(&echo)
            .h1(&mut s)
            .ok();
    });
    let response = String::from_utf8_lossy(&h1_request(addr, &raw)).to_string();
    server.join().unwrap();
    response
}

fn h1_post(path: &str, content_type: &str, body: &[u8]) -> String {
    let mut raw = format!(
        "POST {path} HTTP/1.1\r\nHost: dns.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body);
    h1_serve(raw)
}

#[test]
fn h1_routes_encapsulated_requests_to_the_gateway() {
    let post = |body: &[u8]| h1_post(OHTTP_GATEWAY_PATH, OHTTP_REQUEST_MEDIA_TYPE, body);
    let response = post(b"abc");
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\r\ncontent-type: message/ohttp-res\r\n"));
    assert!(response.contains("\r\ncache-control: private, no-store\r\n"));
    assert!(response.ends_with("\r\n\r\ncba"), "{response}");

    let unknown = post(b"unknown");
    assert!(
        unknown.starts_with("HTTP/1.1 422 Unprocessable Content\r\n"),
        "{unknown}"
    );
    assert_eq!(post(b"unanswered"), "");
    let empty = post(b"");
    assert!(empty.starts_with("HTTP/1.1 400 "), "{empty}");

    let get = format!("GET {OHTTP_GATEWAY_PATH} HTTP/1.1\r\nHost: dns.test\r\nAccept: application/ohttp-keys\r\n\r\n")
        .into_bytes();
    let keys = h1_serve(get);
    assert!(keys.starts_with("HTTP/1.1 200 OK\r\n"), "{keys}");
    assert!(keys.contains("\r\ncontent-type: application/ohttp-keys\r\n"));
    assert!(keys.ends_with("\r\n\r\nkeys"), "{keys}");
}

#[test]
fn h1_refuses_gateway_requests_it_cannot_serve() {
    let at_doh_path = h1_post("/dns-query", OHTTP_REQUEST_MEDIA_TYPE, b"abc");
    assert!(at_doh_path.starts_with("HTTP/1.1 404 "), "{at_doh_path}");
    let wrong_type = h1_post(OHTTP_GATEWAY_PATH, "text/plain", b"abc");
    assert!(wrong_type.starts_with("HTTP/1.1 415 "), "{wrong_type}");
    let dns_query = h1_post(OHTTP_GATEWAY_PATH, "application/dns-message", b"dns");
    assert!(dns_query.starts_with("HTTP/1.1 404 "), "{dns_query}");
}

#[test]
fn h1_relays_encapsulated_requests_at_relay_paths() {
    let post = h1_post;
    let relayed = post("/relay", OHTTP_REQUEST_MEDIA_TYPE, b"abc");
    assert!(relayed.starts_with("HTTP/1.1 200 OK\r\n"), "{relayed}");
    assert!(relayed.contains("\r\ncontent-type: message/ohttp-res\r\n"));
    assert!(relayed.ends_with("\r\n\r\ncba"), "{relayed}");

    let refused = post("/relay", OHTTP_REQUEST_MEDIA_TYPE, b"refused");
    assert!(refused.starts_with("HTTP/1.1 503 "), "{refused}");
    assert!(refused.contains("\r\nproxy-status: OnetDNS; received-status=503\r\n"));
    let denied = post("/relay", OHTTP_REQUEST_MEDIA_TYPE, b"denied");
    assert!(denied.starts_with("HTTP/1.1 403 "), "{denied}");
    assert!(denied.contains("\r\nproxy-status: OnetDNS; error=http_request_denied\r\n"));

    let elsewhere = post("/other", OHTTP_REQUEST_MEDIA_TYPE, b"abc");
    assert!(elsewhere.starts_with("HTTP/1.1 404 "), "{elsewhere}");
    let dns = post("/relay", "application/dns-message", b"dns");
    assert!(dns.starts_with("HTTP/1.1 404 "), "{dns}");
}

fn h1_oblivious_post(path: &str, body: &[u8]) -> String {
    h1_post(path, ODOH_MEDIA_TYPE, body)
}

#[test]
fn h1_routes_oblivious_messages_to_the_target() {
    let response = h1_oblivious_post("/dns-query", b"abc");
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\r\ncontent-type: application/oblivious-dns-message\r\n"));
    assert!(response.contains("\r\ncache-control: no-cache, no-store\r\n"));
    assert!(response.ends_with("\r\n\r\ncba"), "{response}");

    let unknown = h1_oblivious_post("/dns-query", b"unknown");
    assert!(unknown.starts_with("HTTP/1.1 401 "), "{unknown}");
    assert_eq!(h1_oblivious_post("/dns-query", b"unanswered"), "");
    let empty = h1_oblivious_post("/dns-query", b"");
    assert!(empty.starts_with("HTTP/1.1 400 "), "{empty}");
}

#[test]
fn h1_refuses_oblivious_messages_it_cannot_serve() {
    let with_token = h1_oblivious_post("/dns-query/0123abcd", b"abc");
    assert!(with_token.starts_with("HTTP/1.1 404 "), "{with_token}");
    let other_path = h1_oblivious_post("/other", b"abc");
    assert!(other_path.starts_with("HTTP/1.1 404 "), "{other_path}");
}

#[test]
fn h1_routes_proxy_requests_by_their_variables() {
    let relayed = h1_oblivious_post(
        "/dns-query?targethost=odoh.example&targetpath=%2Fdns%2Dquery",
        b"abc",
    );
    assert!(relayed.starts_with("HTTP/1.1 200 OK\r\n"), "{relayed}");
    assert!(relayed.contains("\r\ncontent-type: application/oblivious-dns-message\r\n"));
    assert!(relayed.contains("\r\ncache-control: no-cache, no-store\r\n"));
    assert!(
        relayed.ends_with("\r\n\r\nodoh.example /dns-query abc"),
        "{relayed}"
    );

    let denied = h1_oblivious_post("/dns-query?targethost=denied.example&targetpath=/q", b"abc");
    assert!(denied.starts_with("HTTP/1.1 403 "), "{denied}");
    assert!(denied.contains("\r\nproxy-status: OnetDNS; error=http_request_denied\r\n"));

    let down = h1_oblivious_post("/dns-query?targethost=down.example&targetpath=/q", b"abc");
    assert!(down.starts_with("HTTP/1.1 502 "), "{down}");
    assert!(down.contains("\r\nproxy-status: OnetDNS; error=connection_refused\r\n"));

    let rotated = h1_oblivious_post(
        "/dns-query?targethost=rotated.example&targetpath=/q",
        b"abc",
    );
    assert!(rotated.starts_with("HTTP/1.1 401 "), "{rotated}");
    assert!(rotated.contains("\r\nproxy-status: OnetDNS; received-status=401\r\n"));
}

#[test]
fn malformed_proxy_variables_are_request_errors() {
    for query in [
        "targethost=odoh.example",
        "targetpath=/dns-query",
        "targethost=a.example&targethost=b.example&targetpath=/q",
        "targethost=odoh.example&targetpath=dns-query",
        "targethost=odoh%zz.example&targetpath=/q",
        "targethost=odoh%2.example&targetpath=/q",
        "targethost=odoh%20.example&targetpath=/q",
        "targethost=&targetpath=/q",
    ] {
        let response = h1_oblivious_post(&format!("/dns-query?{query}"), b"abc");
        assert!(response.starts_with("HTTP/1.1 400 "), "{query}: {response}");
        assert!(
            response.contains("\r\nproxy-status: OnetDNS; error=http_request_error\r\n"),
            "{query}: {response}"
        );
    }
    assert_eq!(
        proxy_target(b"/dns-query?ct=1&targetpath=%2Fq&targethost=Odoh.Example"),
        Ok(Some(("Odoh.Example".to_string(), "/q".to_string()))),
        "other variables are ignored, and case is the caller's to judge"
    );
    assert_eq!(proxy_target(b"/dns-query?dns=AAAB"), Ok(None));
}

#[test]
fn h1_serves_configs() {
    let get = b"GET /.well-known/odohconfigs HTTP/1.1\r\nHost: dns.test\r\n\r\n".to_vec();
    let response = h1_serve(get);
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\r\ncontent-type: application/octet-stream\r\n"));
    assert!(response.ends_with("\r\n\r\nconfigs"), "{response}");
}

fn h2_request_on(
    client: &mut TcpStream,
    sid: u32,
    fields: &[(&str, &str)],
    body: &[u8],
) -> (Fields, Vec<u8>) {
    let header_flags = if body.is_empty() {
        flags::END_HEADERS | flags::END_STREAM
    } else {
        flags::END_HEADERS
    };
    let block = hpack::encode_response(fields);
    send_frame(client, frame_type::HEADERS, header_flags, sid, &block).unwrap();
    if !body.is_empty() {
        send_frame(client, frame_type::DATA, flags::END_STREAM, sid, body).unwrap();
    }
    let mut headers = Fields::default();
    let mut response = Vec::new();
    let mut dec = Decoder::new(4096);
    loop {
        let (h, payload) = read_frame(client).expect("the server closed mid-response");
        match h.frame_type {
            frame_type::HEADERS if h.stream_id == sid => {
                headers = dec
                    .decoded(strip_headers(&payload, h.flags).unwrap())
                    .unwrap();
                if h.has_flag(flags::END_STREAM) {
                    break;
                }
            }
            frame_type::DATA if h.stream_id == sid => {
                response.extend_from_slice(strip_padding(&payload, h.flags).unwrap());
                if h.has_flag(flags::END_STREAM) {
                    break;
                }
            }
            frame_type::SETTINGS if !h.has_flag(flags::ACK) => {
                send_frame(client, frame_type::SETTINGS, flags::ACK, 0, &[]).unwrap();
            }
            _ => {}
        }
    }
    (headers, response)
}

#[test]
fn h2_serves_oblivious_messages_and_configs_beside_doh() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        TestServer::new("/dns-query", |q, _| answer(q.to_vec()))
            .oblivious_by(&echo)
            .h2(&mut s)
            .ok();
    });
    let mut client = h2_connect(addr);
    let post = |path| {
        [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "dns.test"),
            (":path", path),
            ("content-type", ODOH_MEDIA_TYPE),
        ]
    };

    let (headers, body) = h2_request_on(&mut client, 1, &post("/dns-query"), b"abc");
    assert_eq!(headers.get(b":status"), Some(&b"200"[..]));
    assert_eq!(
        headers.get(b"content-type"),
        Some(ODOH_MEDIA_TYPE.as_bytes())
    );
    assert_eq!(
        headers.get(b"cache-control"),
        Some(&b"no-cache, no-store"[..])
    );
    assert_eq!(body, b"cba");

    let (headers, _) = h2_request_on(&mut client, 3, &post("/dns-query"), b"unknown");
    assert_eq!(headers.get(b":status"), Some(&b"401"[..]));
    let (headers, _) = h2_request_on(&mut client, 5, &post("/dns-query/laptop"), b"abc");
    assert_eq!(headers.get(b":status"), Some(&b"404"[..]));

    let block = hpack::encode_response(&post("/dns-query"));
    open_stream(&mut client, 7, &block);
    send_frame(
        &mut client,
        frame_type::DATA,
        flags::END_STREAM,
        7,
        b"unanswered",
    )
    .unwrap();
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![(7, error_code::CANCEL)],
        "an unanswered message must end its own stream, not the proxy's connection"
    );

    let get = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", ODOH_CONFIGS_PATH),
    ];
    let (headers, body) = h2_request_on(&mut client, 9, &get, b"");
    assert_eq!(headers.get(b":status"), Some(&b"200"[..]));
    assert_eq!(body, b"configs");

    assert_eq!(h2_exchange_on(&mut client, 11, b"dns"), b"dns");
    drop(client);
    server.join().unwrap();
}

#[test]
fn h2_relays_encapsulated_requests_beside_doh() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        TestServer::new("/dns-query", |q, _| answer(q.to_vec()))
            .oblivious_by(&echo)
            .h2(&mut s)
            .ok();
    });
    let mut client = h2_connect(addr);
    let post = |path, content_type| {
        [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "dns.test"),
            (":path", path),
            ("content-type", content_type),
        ]
    };
    let relayed = post("/relay", OHTTP_REQUEST_MEDIA_TYPE);
    let (headers, body) = h2_request_on(&mut client, 1, &relayed, b"abc");
    assert_eq!(headers.get(b":status"), Some(&b"200"[..]));
    assert_eq!(
        headers.get(b"content-type"),
        Some(OHTTP_RESPONSE_MEDIA_TYPE.as_bytes())
    );
    assert_eq!(body, b"cba");

    let (headers, body) = h2_request_on(&mut client, 3, &relayed, b"refused");
    assert_eq!(headers.get(b":status"), Some(&b"503"[..]));
    assert_eq!(
        headers.get(b"proxy-status"),
        Some(&b"OnetDNS; received-status=503"[..])
    );
    assert!(body.is_empty());
    let elsewhere = post("/other", OHTTP_REQUEST_MEDIA_TYPE);
    let (headers, _) = h2_request_on(&mut client, 5, &elsewhere, b"abc");
    assert_eq!(headers.get(b":status"), Some(&b"404"[..]));
    assert_eq!(h2_exchange_on(&mut client, 9, b"dns"), b"dns");
    drop(client);
    server.join().unwrap();
}

#[test]
fn h2_serves_the_gateway_beside_doh() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        TestServer::new("/dns-query", |q, _| answer(q.to_vec()))
            .oblivious_by(&echo)
            .h2(&mut s)
            .ok();
    });
    let mut client = h2_connect(addr);
    let post = |path, content_type| {
        [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "dns.test"),
            (":path", path),
            ("content-type", content_type),
        ]
    };
    let encapsulated = post(OHTTP_GATEWAY_PATH, OHTTP_REQUEST_MEDIA_TYPE);

    let (headers, body) = h2_request_on(&mut client, 1, &encapsulated, b"abc");
    assert_eq!(headers.get(b":status"), Some(&b"200"[..]));
    assert_eq!(
        headers.get(b"content-type"),
        Some(OHTTP_RESPONSE_MEDIA_TYPE.as_bytes())
    );
    assert_eq!(
        headers.get(b"cache-control"),
        Some(&b"private, no-store"[..])
    );
    assert_eq!(body, b"cba");

    let (headers, _) = h2_request_on(&mut client, 3, &encapsulated, b"unknown");
    assert_eq!(headers.get(b":status"), Some(&b"422"[..]));
    let at_doh_path = post("/dns-query", OHTTP_REQUEST_MEDIA_TYPE);
    let (headers, _) = h2_request_on(&mut client, 5, &at_doh_path, b"abc");
    assert_eq!(headers.get(b":status"), Some(&b"404"[..]));
    let wrong_type = post(OHTTP_GATEWAY_PATH, "text/plain");
    let (headers, _) = h2_request_on(&mut client, 7, &wrong_type, b"abc");
    assert_eq!(headers.get(b":status"), Some(&b"415"[..]));

    let block = hpack::encode_response(&encapsulated);
    open_stream(&mut client, 9, &block);
    send_frame(
        &mut client,
        frame_type::DATA,
        flags::END_STREAM,
        9,
        b"unanswered",
    )
    .unwrap();
    assert_eq!(
        resets(&barrier(&mut client)),
        vec![(7, error_code::NO_ERROR), (9, error_code::CANCEL)],
        "a refused type needs no body, and an unanswered request must end its own stream, not the \
         relay's connection"
    );

    let get = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", OHTTP_GATEWAY_PATH),
        ("accept", OHTTP_KEYS_MEDIA_TYPE),
    ];
    let (headers, body) = h2_request_on(&mut client, 11, &get, b"");
    assert_eq!(headers.get(b":status"), Some(&b"200"[..]));
    assert_eq!(
        headers.get(b"content-type"),
        Some(OHTTP_KEYS_MEDIA_TYPE.as_bytes())
    );
    assert_eq!(body, b"keys");

    assert_eq!(h2_exchange_on(&mut client, 13, b"dns"), b"dns");
    drop(client);
    server.join().unwrap();
}

#[test]
fn h2_client_fetches_configs_and_sends_oblivious_messages() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        TestServer::new("/dns-query", |q, _| answer(q.to_vec()))
            .oblivious_by(&echo)
            .h2(&mut s)
            .ok();
    });
    let mut client = crate::H2Client::connect(deadline_connect(addr)).unwrap();
    assert_eq!(
        client.key_configs("dns.test", ODOH_CONFIGS_PATH).unwrap(),
        b"configs"
    );
    assert_eq!(
        client
            .oblivious_probed(
                "dns.test",
                "/dns-query",
                b"abc",
                ObliviousMedia::Odoh,
                |_| {}
            )
            .unwrap(),
        b"cba"
    );
    assert!(matches!(
        client.oblivious_probed(
            "dns.test",
            "/dns-query",
            b"unknown",
            ObliviousMedia::Odoh,
            |_| {}
        ),
        Err(H2Error::BadStatus(401))
    ));
    assert_eq!(
        client
            .oblivious_probed(
                "dns.test",
                OHTTP_GATEWAY_PATH,
                b"abc",
                ObliviousMedia::Ohttp,
                |_| {}
            )
            .unwrap(),
        b"cba"
    );
    assert!(matches!(
        client.oblivious_probed(
            "dns.test",
            OHTTP_GATEWAY_PATH,
            b"unknown",
            ObliviousMedia::Ohttp,
            |_| {}
        ),
        Err(H2Error::BadStatus(422))
    ));
    assert_eq!(
        client.query("dns.test", "/dns-query", b"dns").unwrap().0,
        b"\0\0s",
        "the connection stays usable after an error status"
    );
    drop(client);
    server.join().unwrap();
}
