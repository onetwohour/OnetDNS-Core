use super::*;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::thread;

use crate::frame::{error_code, flags, frame_type};
use crate::hpack::{self, Decoder};
use crate::server::testing::{
    answer, barrier, h1_request, h2_connect, h2_exchange_on, open_stream, resets,
};
use crate::server::{serve_doh_h1_with_deadline_reset, serve_doh_with_deadline_reset};
use crate::testutil::{deadline_accept, deadline_connect};
use crate::wire::{header, read_frame, send_frame, strip_headers, strip_padding};
use crate::{H2Error, ObliviousMedia};

/// Reverses the message; "unknown" stands for another key, "drop" for a relay refused outright
/// and "unanswered" for a query the resolver does not answer.
struct EchoTarget {
    is_target: bool,
}

impl Oblivious for EchoTarget {
    fn configs(&self) -> Option<Vec<u8>> {
        self.is_target.then(|| b"configs".to_vec())
    }

    fn target(&self, message: &[u8]) -> ObliviousReply {
        match message {
            b"unknown" => ObliviousReply::Status("401"),
            b"drop" => ObliviousReply::Drop,
            b"unanswered" => ObliviousReply::Unanswered,
            _ => ObliviousReply::Message(message.iter().rev().copied().collect()),
        }
    }

    /// Echoes where it would relay; a few hosts stand for the ways a relay ends.
    fn proxy(&self, target_host: &str, target_path: &str, message: &[u8]) -> ObliviousReply {
        match target_host {
            "denied.example" => ObliviousReply::ProxyError {
                status: "403",
                error: "http_request_denied",
            },
            "down.example" => ObliviousReply::ProxyError {
                status: "502",
                error: "connection_refused",
            },
            "rotated.example" => ObliviousReply::TargetStatus(401),
            _ => {
                let mut echoed = format!("{target_host} {target_path} ").into_bytes();
                echoed.extend_from_slice(message);
                ObliviousReply::Message(echoed)
            }
        }
    }
}

/// Reverses the request; "unknown" stands for a key it does not hold and "unanswered" for a
/// query the resolver does not answer.
struct EchoGateway;

impl ObliviousHttp for EchoGateway {
    fn keys(&self) -> Option<Vec<u8>> {
        Some(b"keys".to_vec())
    }

    fn answer(&self, encapsulated: &[u8]) -> Option<GatewayReply> {
        Some(match encapsulated {
            b"unknown" => GatewayReply::Status("422"),
            b"unanswered" => GatewayReply::Unanswered,
            _ => GatewayReply::Response(encapsulated.iter().rev().copied().collect()),
        })
    }

    fn relays(&self, _: &[u8]) -> bool {
        false
    }

    fn relay(&self, _: &[u8], _: &[u8]) -> ObliviousReply {
        unreachable!("no relay resources")
    }
}

/// Relays at /relay to a gateway that reverses the request; "refused" stands for a gateway
/// answering 503 and "denied" for a client the relay does not admit.
struct EchoRelay;

impl ObliviousHttp for EchoRelay {
    fn keys(&self) -> Option<Vec<u8>> {
        None
    }

    fn answer(&self, _: &[u8]) -> Option<GatewayReply> {
        None
    }

    fn relays(&self, path: &[u8]) -> bool {
        path == b"/relay"
    }

    fn relay(&self, path: &[u8], encapsulated: &[u8]) -> ObliviousReply {
        assert_eq!(path, b"/relay");
        match encapsulated {
            b"refused" => ObliviousReply::TargetStatus(503),
            b"denied" => ObliviousReply::ProxyError {
                status: "403",
                error: "http_request_denied",
            },
            _ => ObliviousReply::Message(encapsulated.iter().rev().copied().collect()),
        }
    }
}

type EchoOhttp = Option<&'static (dyn ObliviousHttp + Sync)>;

fn h1_oblivious(raw: Vec<u8>, oblivious: Option<EchoTarget>) -> String {
    h1_serve(raw, oblivious, None)
}

fn h1_serve(raw: Vec<u8>, oblivious: Option<EchoTarget>, ohttp: EchoOhttp) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        serve_doh_h1_with_deadline_reset(
            &mut s,
            "/dns-query",
            |q, _| answer(q.to_vec()),
            |_| {},
            oblivious.as_ref().map(|target| target as &dyn Oblivious),
            ohttp.map(|ohttp| ohttp as &dyn ObliviousHttp),
        )
        .ok();
    });
    let response = String::from_utf8_lossy(&h1_request(addr, &raw)).to_string();
    server.join().unwrap();
    response
}

fn h1_gateway_post(path: &str, content_type: &str, body: &[u8], ohttp: EchoOhttp) -> String {
    let mut raw = format!(
        "POST {path} HTTP/1.1\r\nHost: dns.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body);
    h1_serve(raw, None, ohttp)
}

#[test]
fn h1_routes_encapsulated_requests_to_the_gateway() {
    let post = |body: &[u8]| {
        h1_gateway_post(
            OHTTP_GATEWAY_PATH,
            OHTTP_REQUEST_MEDIA_TYPE,
            body,
            Some(&EchoGateway),
        )
    };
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
    let keys = h1_serve(get.clone(), None, Some(&EchoGateway));
    assert!(keys.starts_with("HTTP/1.1 200 OK\r\n"), "{keys}");
    assert!(keys.contains("\r\ncontent-type: application/ohttp-keys\r\n"));
    assert!(keys.ends_with("\r\n\r\nkeys"), "{keys}");
    let no_gateway = h1_serve(get, None, None);
    assert!(no_gateway.starts_with("HTTP/1.1 404 "), "{no_gateway}");
}

#[test]
/// The gateway takes encapsulated requests at its own path only, and its path is not a DoH path.
fn h1_refuses_gateway_requests_it_cannot_serve() {
    let at_doh_path = h1_gateway_post(
        "/dns-query",
        OHTTP_REQUEST_MEDIA_TYPE,
        b"abc",
        Some(&EchoGateway),
    );
    assert!(at_doh_path.starts_with("HTTP/1.1 404 "), "{at_doh_path}");
    let no_gateway = h1_gateway_post(OHTTP_GATEWAY_PATH, OHTTP_REQUEST_MEDIA_TYPE, b"abc", None);
    assert!(no_gateway.starts_with("HTTP/1.1 415 "), "{no_gateway}");
    let wrong_type = h1_gateway_post(OHTTP_GATEWAY_PATH, "text/plain", b"abc", Some(&EchoGateway));
    assert!(wrong_type.starts_with("HTTP/1.1 415 "), "{wrong_type}");
    let dns_query = h1_gateway_post(
        OHTTP_GATEWAY_PATH,
        "application/dns-message",
        b"dns",
        Some(&EchoGateway),
    );
    assert!(dns_query.starts_with("HTTP/1.1 404 "), "{dns_query}");
}

#[test]
fn h1_relays_encapsulated_requests_at_relay_paths() {
    let post = |path, content_type, body: &[u8]| {
        h1_gateway_post(path, content_type, body, Some(&EchoRelay))
    };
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
    let at_gateway = post(OHTTP_GATEWAY_PATH, OHTTP_REQUEST_MEDIA_TYPE, b"abc");
    assert!(at_gateway.starts_with("HTTP/1.1 404 "), "{at_gateway}");
}

fn h1_oblivious_post(path: &str, body: &[u8], oblivious: Option<EchoTarget>) -> String {
    let mut raw = format!(
        "POST {path} HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/oblivious-dns-message\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body);
    h1_oblivious(raw, oblivious)
}

const TARGET: Option<EchoTarget> = Some(EchoTarget { is_target: true });

#[test]
fn h1_routes_oblivious_messages_to_the_target() {
    let response = h1_oblivious_post("/dns-query", b"abc", TARGET);
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\r\ncontent-type: application/oblivious-dns-message\r\n"));
    assert!(response.contains("\r\ncache-control: no-cache, no-store\r\n"));
    assert!(response.ends_with("\r\n\r\ncba"), "{response}");

    let unknown = h1_oblivious_post("/dns-query", b"unknown", TARGET);
    assert!(unknown.starts_with("HTTP/1.1 401 "), "{unknown}");
    assert_eq!(h1_oblivious_post("/dns-query", b"drop", TARGET), "");
    assert_eq!(h1_oblivious_post("/dns-query", b"unanswered", TARGET), "");
    let empty = h1_oblivious_post("/dns-query", b"", TARGET);
    assert!(empty.starts_with("HTTP/1.1 400 "), "{empty}");
}

#[test]
/// A client ID in the path means nothing for a relayed message, and a listener that is not a
/// target treats the type like any other it does not take.
fn h1_refuses_oblivious_messages_it_cannot_serve() {
    let with_id = h1_oblivious_post("/dns-query/laptop", b"abc", TARGET);
    assert!(with_id.starts_with("HTTP/1.1 404 "), "{with_id}");
    let other_path = h1_oblivious_post("/other", b"abc", TARGET);
    assert!(other_path.starts_with("HTTP/1.1 404 "), "{other_path}");
    let no_service = h1_oblivious_post("/dns-query", b"abc", None);
    assert!(no_service.starts_with("HTTP/1.1 415 "), "{no_service}");
}

#[test]
fn h1_routes_proxy_requests_by_their_variables() {
    let relayed = h1_oblivious_post(
        "/dns-query?targethost=odoh.example&targetpath=%2Fdns%2Dquery",
        b"abc",
        TARGET,
    );
    assert!(relayed.starts_with("HTTP/1.1 200 OK\r\n"), "{relayed}");
    assert!(relayed.contains("\r\ncontent-type: application/oblivious-dns-message\r\n"));
    assert!(relayed.contains("\r\ncache-control: no-cache, no-store\r\n"));
    assert!(
        relayed.ends_with("\r\n\r\nodoh.example /dns-query abc"),
        "{relayed}"
    );

    let denied = h1_oblivious_post(
        "/dns-query?targethost=denied.example&targetpath=/q",
        b"abc",
        TARGET,
    );
    assert!(denied.starts_with("HTTP/1.1 403 "), "{denied}");
    assert!(denied.contains("\r\nproxy-status: OnetDNS; error=http_request_denied\r\n"));

    let down = h1_oblivious_post(
        "/dns-query?targethost=down.example&targetpath=/q",
        b"abc",
        TARGET,
    );
    assert!(down.starts_with("HTTP/1.1 502 "), "{down}");
    assert!(down.contains("\r\nproxy-status: OnetDNS; error=connection_refused\r\n"));

    let rotated = h1_oblivious_post(
        "/dns-query?targethost=rotated.example&targetpath=/q",
        b"abc",
        TARGET,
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
        let response = h1_oblivious_post(&format!("/dns-query?{query}"), b"abc", TARGET);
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
fn h1_serves_configs_only_on_a_target() {
    let get = b"GET /.well-known/odohconfigs HTTP/1.1\r\nHost: dns.test\r\n\r\n".to_vec();
    let response = h1_oblivious(get.clone(), TARGET);
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(response.contains("\r\ncontent-type: application/octet-stream\r\n"));
    assert!(response.ends_with("\r\n\r\nconfigs"), "{response}");

    let not_target = h1_oblivious(get.clone(), Some(EchoTarget { is_target: false }));
    assert!(not_target.starts_with("HTTP/1.1 404 "), "{not_target}");
    let plain = h1_oblivious(get, None);
    assert!(plain.starts_with("HTTP/1.1 404 "), "{plain}");
}

/// Sends one request on a stream and returns the response header fields and body.
fn h2_request_on(
    client: &mut TcpStream,
    sid: u32,
    fields: &[(&str, &str)],
    body: &[u8],
) -> (Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>) {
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
    let mut headers = Vec::new();
    let mut response = Vec::new();
    let mut dec = Decoder::new(4096);
    loop {
        let (h, payload) = read_frame(client).expect("the server closed mid-response");
        match h.frame_type {
            frame_type::HEADERS if h.stream_id == sid => {
                headers = dec
                    .decode(strip_headers(&payload, h.flags).unwrap())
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
        let target = EchoTarget { is_target: true };
        serve_doh_with_deadline_reset(
            &mut s,
            "/dns-query",
            |q, _| answer(q.to_vec()),
            |_| {},
            &AtomicBool::new(false),
            Some(&target),
            None,
        )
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
    assert_eq!(header(&headers, b":status"), Some(&b"200"[..]));
    assert_eq!(
        header(&headers, b"content-type"),
        Some(ODOH_MEDIA_TYPE.as_bytes())
    );
    assert_eq!(
        header(&headers, b"cache-control"),
        Some(&b"no-cache, no-store"[..])
    );
    assert_eq!(body, b"cba");

    let (headers, _) = h2_request_on(&mut client, 3, &post("/dns-query"), b"unknown");
    assert_eq!(header(&headers, b":status"), Some(&b"401"[..]));
    let (headers, _) = h2_request_on(&mut client, 5, &post("/dns-query/laptop"), b"abc");
    assert_eq!(header(&headers, b":status"), Some(&b"404"[..]));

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
    assert_eq!(header(&headers, b":status"), Some(&b"200"[..]));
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
        serve_doh_with_deadline_reset(
            &mut s,
            "/dns-query",
            |q, _| answer(q.to_vec()),
            |_| {},
            &AtomicBool::new(false),
            None,
            Some(&EchoRelay),
        )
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
    assert_eq!(header(&headers, b":status"), Some(&b"200"[..]));
    assert_eq!(
        header(&headers, b"content-type"),
        Some(OHTTP_RESPONSE_MEDIA_TYPE.as_bytes())
    );
    assert_eq!(body, b"cba");

    let (headers, body) = h2_request_on(&mut client, 3, &relayed, b"refused");
    assert_eq!(header(&headers, b":status"), Some(&b"503"[..]));
    assert_eq!(
        header(&headers, b"proxy-status"),
        Some(&b"OnetDNS; received-status=503"[..])
    );
    assert!(body.is_empty());
    let elsewhere = post("/other", OHTTP_REQUEST_MEDIA_TYPE);
    let (headers, _) = h2_request_on(&mut client, 5, &elsewhere, b"abc");
    assert_eq!(header(&headers, b":status"), Some(&b"404"[..]));
    let keys = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", OHTTP_GATEWAY_PATH),
    ];
    let (headers, _) = h2_request_on(&mut client, 7, &keys, b"");
    assert_eq!(header(&headers, b":status"), Some(&b"404"[..]));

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
        serve_doh_with_deadline_reset(
            &mut s,
            "/dns-query",
            |q, _| answer(q.to_vec()),
            |_| {},
            &AtomicBool::new(false),
            None,
            Some(&EchoGateway),
        )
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
    assert_eq!(header(&headers, b":status"), Some(&b"200"[..]));
    assert_eq!(
        header(&headers, b"content-type"),
        Some(OHTTP_RESPONSE_MEDIA_TYPE.as_bytes())
    );
    assert_eq!(
        header(&headers, b"cache-control"),
        Some(&b"private, no-store"[..])
    );
    assert_eq!(body, b"cba");

    let (headers, _) = h2_request_on(&mut client, 3, &encapsulated, b"unknown");
    assert_eq!(header(&headers, b":status"), Some(&b"422"[..]));
    let at_doh_path = post("/dns-query", OHTTP_REQUEST_MEDIA_TYPE);
    let (headers, _) = h2_request_on(&mut client, 5, &at_doh_path, b"abc");
    assert_eq!(header(&headers, b":status"), Some(&b"404"[..]));
    let wrong_type = post(OHTTP_GATEWAY_PATH, "text/plain");
    let (headers, _) = h2_request_on(&mut client, 7, &wrong_type, b"abc");
    assert_eq!(header(&headers, b":status"), Some(&b"415"[..]));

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
        vec![(9, error_code::CANCEL)],
        "an unanswered request must end its own stream, not the relay's connection"
    );

    let get = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", OHTTP_GATEWAY_PATH),
        ("accept", OHTTP_KEYS_MEDIA_TYPE),
    ];
    let (headers, body) = h2_request_on(&mut client, 11, &get, b"");
    assert_eq!(header(&headers, b":status"), Some(&b"200"[..]));
    assert_eq!(
        header(&headers, b"content-type"),
        Some(OHTTP_KEYS_MEDIA_TYPE.as_bytes())
    );
    assert_eq!(body, b"keys");

    assert_eq!(h2_exchange_on(&mut client, 13, b"dns"), b"dns");
    drop(client);
    server.join().unwrap();
}

#[test]
/// The client half of ODoH and OHTTP: configs by GET, messages by POST in each protocol's media
/// type, and a stale key as status 401.
fn h2_client_fetches_configs_and_sends_oblivious_messages() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut s = deadline_accept(&listener);
        let target = EchoTarget { is_target: true };
        serve_doh_with_deadline_reset(
            &mut s,
            "/dns-query",
            |q, _| answer(q.to_vec()),
            |_| {},
            &AtomicBool::new(false),
            Some(&target),
            Some(&EchoGateway),
        )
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
        client.query("dns.test", "/dns-query", b"dns").unwrap(),
        b"dns",
        "the connection stays usable after an error status"
    );
    drop(client);
    server.join().unwrap();
}
