use super::*;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_runtime::stream::{StreamListener, TestSession, MESSAGE_DEADLINE};
use onetdns_runtime::Handler;
use onetdns_tls::ServerConfig;

use super::super::testing::{
    answer_in_bhttp, client_config, counting, doh_in_bhttp, http_service, listen_with,
    memory_per_connection, self_signed_alpn, session_with, tls_service, Taking, LONGER_SECRETS,
};

fn serve(tls: ServerConfig, handler: Arc<NativeServer>, oblivious: ObliviousDoh) -> StreamListener {
    listen_with(tls, |handler| doh_serving(handler, oblivious), handler)
}

use std::io::{Read, Write};

use onetdns_config::{Config, OhttpRelay};
use onetdns_core::{BlockResponse, SnapshotCell};
use onetdns_filter::build_from_str;
use onetdns_forward::odoh::{proxy_request_path, PublicConfig, TargetKey};
use onetdns_forward::ohttp::{GatewayKey, KeyConfig};
use onetdns_forward::{Forwarder, HttpServer, HttpVersion};
use onetdns_http2::frame::{self, flags, frame_type, FrameHeader};
use onetdns_http2::hpack;
use onetdns_proto::{Message, Name, RData, RecordType};
use onetdns_security::IpAcl;
use onetdns_tls::hpke::PrivateKey;
use onetdns_tls::{client_handshake, ClientConfig, Identity, TlsStream, TrustStore};

use crate::generation::testing::QueryHandler;
use crate::testing::{CertifiedClient, CertifiedClients, PathTokens};
use crate::transport::oblivious::ObliviousDoh;
use onetdns_core::test_sockets::upstream_answering;
use onetdns_resolver::backend::Base;
use onetdns_server::testing::AlwaysThrottle;
use onetdns_server::NativeServer;

fn native_handler() -> Arc<NativeServer> {
    native_handler_with(IpAcl::allow_all())
}

fn native_handler_with(acl: IpAcl) -> Arc<NativeServer> {
    let engine = build_from_str("||blocked.test^\n", "", BlockResponse::NxDomain);
    Arc::new(
        NativeServer::over(
            Arc::new(SnapshotCell::from_pointee(engine)),
            Base::from(Forwarder::new(
                vec![upstream_answering([9, 9, 9, 9].into())],
                Duration::from_secs(2),
            )),
            60,
        )
        .behind(acl),
    )
}

fn self_signed() -> (ServerConfig, Arc<TrustStore>) {
    self_signed_alpn(vec![b"h2".to_vec()])
}

fn read_frame<S: Read>(s: &mut S) -> Option<(FrameHeader, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let h = FrameHeader::parse(&hdr)?;
    let mut p = vec![0u8; h.length as usize];
    s.read_exact(&mut p).ok()?;
    Some((h, p))
}

fn doh_post(
    addr: SocketAddr,
    trust: Arc<TrustStore>,
    path: &str,
    identity: Option<Arc<Identity>>,
    query: &[u8],
) -> (String, Vec<u8>) {
    let head = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", path),
        ("content-type", "application/dns-message"),
    ];
    let (fields, body) = ask_h2(addr, trust, identity, &head, query);
    let status = fields.get(b":status").unwrap_or_default();
    (String::from_utf8_lossy(status).into_owned(), body)
}

fn ask_h2(
    addr: SocketAddr,
    trust: Arc<TrustStore>,
    identity: Option<Arc<Identity>>,
    head: &[(&str, &str)],
    body: &[u8],
) -> (onetdns_http2::Fields, Vec<u8>) {
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let cfg = ClientConfig {
        server_name: "dns.test".into(),
        roots: Some(trust.clone()),
        alpn: vec![b"h2".to_vec()],
        identity,
        ..Default::default()
    };
    let conn = client_handshake(&mut tcp, cfg).expect("클라 핸드셰이크");
    assert_eq!(conn.alpn(), Some(b"h2".as_slice()), "h2 협상");
    let mut s = TlsStream::new(conn, tcp);

    s.write_all(frame::PREFACE).unwrap();
    let mut f = Vec::new();
    frame::write_frame(&mut f, frame_type::SETTINGS, 0, 0, &[]);
    s.write_all(&f).unwrap();

    let block = hpack::encode_response(head);
    let mut f = Vec::new();
    frame::write_frame(&mut f, frame_type::HEADERS, flags::END_HEADERS, 1, &block);
    frame::write_frame(&mut f, frame_type::DATA, flags::END_STREAM, 1, body);
    s.write_all(&f).unwrap();

    let mut body = Vec::new();
    let mut dec = hpack::Decoder::new(4096);
    let mut hs = onetdns_http2::Fields::default();
    while let Some((h, payload)) = read_frame(&mut s) {
        match h.frame_type {
            frame_type::HEADERS => {
                dec.decode(&payload, &mut Vec::new(), |line| {
                    hs.push(line.name, line.value)
                })
                .unwrap();
                if h.has_flag(flags::END_STREAM) {
                    break;
                }
            }
            frame_type::DATA => {
                body.extend_from_slice(&payload);
                if h.has_flag(flags::END_STREAM) {
                    break;
                }
            }
            frame_type::SETTINGS if !h.has_flag(flags::ACK) => {
                let mut a = Vec::new();
                frame::write_frame(&mut a, frame_type::SETTINGS, flags::ACK, 0, &[]);
                s.write_all(&a).unwrap();
            }
            _ => {}
        }
    }
    (hs, body)
}

#[test]
fn a_path_token_names_the_doh_client_only_while_a_client_entry_lists_it() {
    let (tls, trust) = self_signed();
    let l = serve(tls, PathTokens::server(), ObliviousDoh::default());
    let query = onetdns_core::test_sockets::query(0, PathTokens::BLOCKED);
    PathTokens::assert_checked(|path| {
        let (status, body) = doh_post(l.addr(), trust.clone(), path, None, &query);
        (
            status,
            (!body.is_empty()).then(|| Message::parse(&body).unwrap()),
        )
    });
}

#[test]
fn doh_h2_over_self_tls_resolves() {
    let (tls, trust) = self_signed();
    let handler = native_handler();
    let l = serve(tls, handler, ObliviousDoh::default());

    let query = Message::query(
        0x7777,
        Name::from_str("allowed.test").unwrap(),
        RecordType::A,
    );
    let (status, resp_bytes) = doh_post(
        l.addr(),
        trust,
        "/dns-query",
        None,
        &query.try_encode().unwrap(),
    );
    assert_eq!(status, "200");
    let resp = Message::parse(&resp_bytes).unwrap();
    assert_eq!(resp.header.id, 0x7777);
    assert_eq!(resp.answers.len(), 1, "A 레코드 1개");
    match &resp.answers[0].rdata {
        RData::A(ip) => assert_eq!(*ip, std::net::Ipv4Addr::new(9, 9, 9, 9)),
        o => panic!("A 기대, {o:?}"),
    }
    let started = Instant::now();
    drop(l);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_client_certificate_identifies_the_doh_client() {
    let clients = CertifiedClients::new();
    let (tls, trust) = self_signed();
    let tls = tls.with_client_ca(clients.ca.clone());
    let l = serve(tls, clients.server(), ObliviousDoh::default());
    let post = |path: &str, name: &str, client: &CertifiedClient| {
        let query = Message::query(0, Name::from_str(name).unwrap(), RecordType::A);
        let query = query.try_encode().unwrap();
        doh_post(
            l.addr(),
            trust.clone(),
            path,
            Some(client.identity.clone()),
            &query,
        )
    };
    let answer = |path: &str, name: &str, client: &CertifiedClient| {
        let (status, body) = post(path, name, client);
        assert_eq!(status, "200", "{path}");
        Message::parse(&body).unwrap()
    };

    clients.assert_told_apart(|name, client| answer("/dns-query", name, client));
    clients.assert_told_apart(|name, client| {
        answer(&format!("/dns-query/{}", PathTokens::LISTED), name, client)
    });
    let (status, _) = post(
        &format!("/dns-query/{}", PathTokens::UNLISTED),
        "printer.test",
        &clients.known,
    );
    assert_eq!(
        status, "403",
        "인증서가 있어도 어느 항목도 나열하지 않은 토큰은 거절해야 합니다"
    );
}

fn doh_post_h1(addr: SocketAddr, trust: Arc<TrustStore>, query: &[u8]) -> Vec<u8> {
    let (head, body) = https_post_h1(addr, trust, "application/dns-message", query);
    assert!(head.starts_with("HTTP/1.1 200"), "200 응답: {head}");
    body
}

fn https_post_h1(
    addr: SocketAddr,
    trust: Arc<TrustStore>,
    content_type: &str,
    body: &[u8],
) -> (String, Vec<u8>) {
    https_post_path_h1(addr, trust, "/dns-query", content_type, body)
}

fn https_post_path_h1(
    addr: SocketAddr,
    trust: Arc<TrustStore>,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> (String, Vec<u8>) {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: dns.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    https_h1(addr, trust, &req)
}

fn odoh_target() -> ObliviousDoh {
    ObliviousDoh::target(TargetKey::new(PrivateKey::generate()))
}

fn https_h1(addr: SocketAddr, trust: Arc<TrustStore>, req: &[u8]) -> (String, Vec<u8>) {
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let cfg = ClientConfig {
        server_name: "dns.test".into(),
        roots: Some(trust.clone()),
        alpn: vec![b"http/1.1".to_vec()],
        ..Default::default()
    };
    let conn = client_handshake(&mut tcp, cfg).expect("클라 핸드셰이크");
    assert_eq!(conn.alpn(), Some(b"http/1.1".as_slice()), "http/1.1 협상");
    let mut s = TlsStream::new(conn, tcp);
    s.write_all(req).unwrap();

    let mut resp = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(split) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&resp[..split]).to_ascii_lowercase();
            if let Some(want) = head.split("\r\n").find_map(|line| {
                line.strip_prefix("content-length:")
                    .and_then(|v| v.trim().parse::<usize>().ok())
            }) {
                if resp.len() >= split + 4 + want {
                    break;
                }
            }
        }
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("헤더 끝");
    let head = std::str::from_utf8(&resp[..split]).unwrap().to_string();
    (head, resp[split + 4..].to_vec())
}

#[test]
/// RFC 8446: only close_notify tells the response was not cut.
fn a_doh_connection_ends_with_close_notify() {
    let (tls, trust) = self_signed_alpn(vec![b"http/1.1".to_vec()]);
    let l = serve(tls, native_handler(), ObliviousDoh::default());
    let query = Message::query(7, Name::from_str("allowed.test").unwrap(), RecordType::A)
        .try_encode()
        .unwrap();
    let mut req = format!(
        "POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    )
    .into_bytes();
    req.extend_from_slice(&query);

    let mut tcp = TcpStream::connect_timeout(&l.addr(), Duration::from_secs(5)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let cfg = ClientConfig {
        server_name: "dns.test".into(),
        roots: Some(trust.clone()),
        alpn: vec![b"http/1.1".to_vec()],
        ..Default::default()
    };
    let mut s = TlsStream::new(client_handshake(&mut tcp, cfg).unwrap(), tcp);
    s.write_all(&req).unwrap();
    let mut response = Vec::new();
    let ended = s.read_to_end(&mut response);
    assert!(response.starts_with(b"HTTP/1.1 200"), "응답이 없습니다");
    assert!(
        ended.is_ok(),
        "응답 뒤에 close_notify 없이 연결을 닫았습니다: {ended:?}"
    );
}

#[test]
fn odoh_queries_resolve_through_the_doh_listener() {
    let (tls, trust) = self_signed_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let l = serve(tls, native_handler(), odoh_target());

    let get =
        b"GET /.well-known/odohconfigs HTTP/1.1\r\nHost: dns.test\r\nConnection: close\r\n\r\n";
    let (head, configs) = https_h1(l.addr(), trust.clone(), get);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let config = PublicConfig::from_configs(&configs).unwrap();

    let ask = |name: &str, id: u16| {
        let query = Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
        let (message, pending) = config.seal_query(&query.try_encode().unwrap()).unwrap();
        let (head, body) = https_post_h1(
            l.addr(),
            trust.clone(),
            onetdns_http2::ODOH_MEDIA_TYPE,
            &message,
        );
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(head.contains("cache-control: no-cache, no-store"), "{head}");
        Message::parse(&pending.open_response(&body).unwrap()).unwrap()
    };
    let allowed = ask("allowed.test", 0x6161);
    assert_eq!(allowed.header.id, 0x6161);
    assert!(matches!(
        allowed.answers[0].rdata,
        RData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
    ));
    let blocked = ask("blocked.test", 0x6262);
    assert_eq!(
        blocked.header.rcode,
        onetdns_proto::ResponseCode::NXDomain.0
    );

    let other_key = TargetKey::new(PrivateKey::generate());
    let stale = PublicConfig::from_configs(&other_key.configs()).unwrap();
    let query = Message::query(1, Name::from_str("allowed.test").unwrap(), RecordType::A);
    let (message, _) = stale.seal_query(&query.try_encode().unwrap()).unwrap();
    let (head, _) = https_post_h1(l.addr(), trust, onetdns_http2::ODOH_MEDIA_TYPE, &message);
    assert!(
        head.starts_with("HTTP/1.1 401"),
        "a query for another key tells the client to refetch: {head}"
    );
}

#[test]
fn ohttp_requests_resolve_through_the_doh_listener() {
    let (tls, trust) = self_signed_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let gateway = ObliviousDoh::gateway(GatewayKey::new(PrivateKey::generate()));
    let l = serve(tls, native_handler(), gateway);

    let get = b"GET /.well-known/ohttp-gateway HTTP/1.1\r\nHost: dns.test\r\nAccept: application/ohttp-keys\r\nConnection: close\r\n\r\n";
    let (head, keys) = https_h1(l.addr(), trust.clone(), get);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.contains("content-type: application/ohttp-keys"),
        "{head}"
    );
    let (configs, _) = https_h1(
        l.addr(),
        trust.clone(),
        b"GET /.well-known/odohconfigs HTTP/1.1\r\nHost: dns.test\r\nConnection: close\r\n\r\n",
    );
    assert!(
        configs.starts_with("HTTP/1.1 404"),
        "not an ODoH target: {configs}"
    );

    let send = |method: &str, path: String, content: Vec<u8>| {
        let request = doh_in_bhttp(method.as_bytes(), path.as_bytes(), &content);
        let (encapsulated, client) = KeyConfig::from_keys(&keys)
            .unwrap()
            .encapsulate(&request)
            .unwrap();
        let (head, body) = https_post_path_h1(
            l.addr(),
            trust.clone(),
            onetdns_http2::OHTTP_GATEWAY_PATH,
            onetdns_http2::OHTTP_REQUEST_MEDIA_TYPE,
            &encapsulated,
        );
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(head.contains("content-type: message/ohttp-res"), "{head}");
        assert!(head.contains("cache-control: private, no-store"), "{head}");
        answer_in_bhttp(&client, &body)
    };
    let ask = |name: &str, id: u16| {
        let query = Message::query(id, Name::from_str(name).unwrap(), RecordType::A);
        let (status, answer) = send("POST", "/dns-query".into(), query.try_encode().unwrap());
        assert_eq!(status, 200);
        Message::parse(&answer).unwrap()
    };
    let allowed = ask("allowed.test", 0x7171);
    assert_eq!(allowed.header.id, 0x7171);
    assert!(matches!(
        allowed.answers[0].rdata,
        RData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
    ));
    let blocked = ask("blocked.test", 0x7272);
    assert_eq!(
        blocked.header.rcode,
        onetdns_proto::ResponseCode::NXDomain.0
    );

    let query = Message::query(
        0x7373,
        Name::from_str("allowed.test").unwrap(),
        RecordType::A,
    );
    let by_get = send(
        "GET",
        format!(
            "/dns-query?dns={}",
            onetdns_core::to_base64url(&query.try_encode().unwrap())
        ),
        Vec::new(),
    );
    assert_eq!(by_get.0, 200);
    assert_eq!(Message::parse(&by_get.1).unwrap().header.id, 0x7373);

    let mut update = query.clone();
    update.header.opcode = 5;
    let refused = send("POST", "/dns-query".into(), update.try_encode().unwrap());
    assert_eq!(refused.0, 200);
    assert_eq!(
        Message::parse(&refused.1).unwrap().header.rcode,
        onetdns_proto::ResponseCode::Refused.0
    );
    let elsewhere = send("POST", "/other".into(), query.try_encode().unwrap());
    assert_eq!(elsewhere.0, 404);
    let at_root = send("POST", "/".into(), query.try_encode().unwrap());
    assert_eq!(at_root.0, 200);
    assert_eq!(Message::parse(&at_root.1).unwrap().header.id, 0x7373);

    let stale = GatewayKey::new(PrivateKey::generate());
    let (encapsulated, _) = KeyConfig::from_keys(stale.keys())
        .unwrap()
        .encapsulate(&doh_in_bhttp(b"POST", b"/dns-query", b"query"))
        .unwrap();
    let (head, _) = https_post_path_h1(
        l.addr(),
        trust,
        onetdns_http2::OHTTP_GATEWAY_PATH,
        onetdns_http2::OHTTP_REQUEST_MEDIA_TYPE,
        &encapsulated,
    );
    assert!(
        head.starts_with("HTTP/1.1 422"),
        "a request for another key is refused unencapsulated: {head}"
    );
}

#[test]
fn odoh_proxy_relays_only_to_listed_targets() {
    let (tls, trust) = self_signed_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let target = serve(tls.clone(), native_handler(), odoh_target());
    let cfg = Config {
        odoh_proxy_targets: vec![format!("https://{}/dns-query#dns.test", target.addr())],
        ..Config::default()
    };
    let serve_proxy = |acl: IpAcl| {
        let handler = native_handler_with(acl);
        handler.relay_to(&cfg, &trust);
        serve(tls.clone(), handler, ObliviousDoh::default())
    };
    let proxy = serve_proxy(IpAcl::allow_all());

    let get =
        b"GET /.well-known/odohconfigs HTTP/1.1\r\nHost: dns.test\r\nConnection: close\r\n\r\n";
    let (_, configs) = https_h1(target.addr(), trust.clone(), get);
    let config = PublicConfig::from_configs(&configs).unwrap();
    let (head, _) = https_h1(proxy.addr(), trust.clone(), get);
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "a proxy alone has no key: {head}"
    );

    let query = Message::query(
        0x7171,
        Name::from_str("allowed.test").unwrap(),
        RecordType::A,
    );
    let relayed_path = format!(
        "/dns-query?targethost={}&targetpath=%2Fdns-query",
        target.addr()
    );
    let send = |proxy: SocketAddr, path: &str, config: &PublicConfig| {
        let (message, pending) = config.seal_query(&query.try_encode().unwrap()).unwrap();
        let (head, body) = https_post_path_h1(
            proxy,
            trust.clone(),
            path,
            onetdns_http2::ODOH_MEDIA_TYPE,
            &message,
        );
        (head, body, pending)
    };

    // Twice, so the second rides the pooled target connection.
    for _ in 0..2 {
        let (head, body, pending) = send(proxy.addr(), &relayed_path, &config);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let answer = Message::parse(&pending.open_response(&body).unwrap()).unwrap();
        assert_eq!(answer.header.id, 0x7171);
        assert!(matches!(
            answer.answers[0].rdata,
            RData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
        ));
    }

    let elsewhere = "/dns-query?targethost=odoh.example&targetpath=/dns-query";
    let (head, _, _) = send(proxy.addr(), elsewhere, &config);
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    assert!(
        head.contains("proxy-status: OnetDNS; error=http_request_denied"),
        "{head}"
    );
    let other_path = format!("/dns-query?targethost={}&targetpath=/other", target.addr());
    let (head, _, _) = send(proxy.addr(), &other_path, &config);
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");

    let other_key = TargetKey::new(PrivateKey::generate());
    let stale = PublicConfig::from_configs(&other_key.configs()).unwrap();
    let (head, _, _) = send(proxy.addr(), &relayed_path, &stale);
    assert!(head.starts_with("HTTP/1.1 401"), "{head}");
    assert!(
        head.contains("proxy-status: OnetDNS; received-status=401"),
        "{head}"
    );

    // The certificate does not cover an IP, so the TLS name is given apart.
    let upstream = onetdns_forward::Upstream::odoh(
        proxy.addr(),
        HttpServer::new(
            HttpVersion::Two,
            "dns.test",
            proxy_request_path("/dns-query", &target.addr().to_string(), "/dns-query"),
        ),
        "dns.test",
        target.addr(),
    );
    let forwarder =
        Forwarder::with_upstreams(vec![upstream], Duration::from_secs(5)).with_trust(trust.clone());
    let resolved = Arc::new(forwarder).resolve(&query).unwrap();
    assert_eq!(resolved.header.id, 0x7171);
    assert!(matches!(
        resolved.answers[0].rdata,
        RData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
    ));

    let denying = serve_proxy(IpAcl::new(
        vec![],
        vec!["127.0.0.0/8".parse().unwrap()],
        true,
    ));
    let (head, _, _) = send(denying.addr(), &relayed_path, &config);
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "the ACL applies to relays: {head}"
    );
}

#[test]
fn ohttp_relay_passes_requests_to_its_gateway() {
    let (tls, trust) = self_signed_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let key = GatewayKey::new(PrivateKey::generate());
    let keys = key.keys().to_vec();
    let gateway = serve(tls.clone(), native_handler(), ObliviousDoh::gateway(key));
    let resource = format!(
        "https://{}{}#dns.test",
        gateway.addr(),
        onetdns_http2::OHTTP_GATEWAY_PATH
    );
    let cfg = Config {
        ohttp_relays: vec![OhttpRelay {
            path: "/relay".into(),
            gateway: resource,
        }],
        ..Config::default()
    };
    let serve_relay = |acl: IpAcl| {
        let handler = native_handler_with(acl);
        handler.relay_to(&cfg, &trust);
        serve(tls.clone(), handler, ObliviousDoh::default())
    };
    let relay = serve_relay(IpAcl::allow_all());

    let query = Message::query(
        0x7171,
        Name::from_str("allowed.test").unwrap(),
        RecordType::A,
    );
    let wire = query.try_encode().unwrap();
    let request = doh_in_bhttp(b"POST", b"/dns-query", &wire);
    let send = |relay: SocketAddr, path: &str, keys: &[u8]| {
        let (encapsulated, client) = KeyConfig::from_keys(keys)
            .unwrap()
            .encapsulate(&request)
            .unwrap();
        let (head, body) = https_post_path_h1(
            relay,
            trust.clone(),
            path,
            onetdns_http2::OHTTP_REQUEST_MEDIA_TYPE,
            &encapsulated,
        );
        (head, body, client)
    };

    // Twice, so the second rides the pooled gateway connection.
    for _ in 0..2 {
        let (head, body, client) = send(relay.addr(), "/relay", &keys);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(head.contains("content-type: message/ohttp-res"), "{head}");
        let (status, answer) = answer_in_bhttp(&client, &body);
        assert_eq!(status, 200);
        let answer = Message::parse(&answer).unwrap();
        assert_eq!(answer.header.id, 0x7171);
        assert!(matches!(
            answer.answers[0].rdata,
            RData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
        ));
    }

    // The certificate does not cover an IP, so the TLS name is given apart.
    let upstream = onetdns_forward::Upstream::ohttp(
        relay.addr(),
        HttpServer::new(HttpVersion::Two, "dns.test", "/relay"),
        "dns.test",
        "/dns-query",
        "dns.test",
        gateway.addr(),
    );
    let forwarder =
        Forwarder::with_upstreams(vec![upstream], Duration::from_secs(5)).with_trust(trust.clone());
    let resolved = Arc::new(forwarder).resolve(&query).unwrap();
    assert_eq!(resolved.header.id, 0x7171);
    assert!(matches!(
        resolved.answers[0].rdata,
        RData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
    ));

    let (head, _, _) = send(relay.addr(), "/other", &keys);
    assert!(head.starts_with("HTTP/1.1 404"), "{head}");
    let (head, _, _) = send(relay.addr(), onetdns_http2::OHTTP_GATEWAY_PATH, &keys);
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "a relay alone is no gateway: {head}"
    );

    let stale = GatewayKey::new(PrivateKey::generate());
    let (head, _, _) = send(relay.addr(), "/relay", stale.keys());
    assert!(head.starts_with("HTTP/1.1 422"), "{head}");
    assert!(
        head.contains("proxy-status: OnetDNS; received-status=422"),
        "{head}"
    );

    let denying = serve_relay(IpAcl::new(
        vec![],
        vec!["127.0.0.0/8".parse().unwrap()],
        true,
    ));
    let (head, _, _) = send(denying.addr(), "/relay", &keys);
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "the ACL applies to relays: {head}"
    );
}

#[test]
fn doh_h1_over_self_tls_resolves() {
    let (tls, trust) = self_signed_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let handler = native_handler();
    let l = serve(tls, handler, ObliviousDoh::default());

    let query = Message::query(
        0x4242,
        Name::from_str("allowed.test").unwrap(),
        RecordType::A,
    );
    let resp_bytes = doh_post_h1(l.addr(), trust, &query.try_encode().unwrap());
    let resp = Message::parse(&resp_bytes).unwrap();
    assert_eq!(resp.header.id, 0x4242);
    assert_eq!(resp.answers.len(), 1, "A 레코드 1개");
}

#[test]
fn doh_drops_listed_clients_without_an_http_status() {
    let dropping = || IpAcl::allow_all().with_drop(vec!["127.0.0.0/8".parse().unwrap()]);
    let handler = native_handler_with(dropping());
    let (tls, trust) = self_signed();
    let l = serve(tls, handler.clone(), ObliviousDoh::default());
    let cfg = ClientConfig {
        server_name: "dns.test".into(),
        roots: Some(trust.clone()),
        alpn: vec![b"h2".to_vec()],
        ..Default::default()
    };
    let connect = || {
        let tcp = TcpStream::connect_timeout(&l.addr(), Duration::from_secs(5)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp
    };

    let mut tcp = connect();
    assert!(
        client_handshake(&mut tcp, cfg.clone()).is_err(),
        "버리는 주소와 TLS 핸드셰이크를 마쳤습니다"
    );

    handler.set_acl(IpAcl::allow_all());
    let mut tcp = connect();
    let conn = client_handshake(&mut tcp, cfg).expect("허용한 주소와 핸드셰이크하지 못했습니다");
    let mut s = TlsStream::new(conn, tcp);
    let mut f = Vec::new();
    f.extend_from_slice(frame::PREFACE);
    frame::write_frame(&mut f, frame_type::SETTINGS, 0, 0, &[]);
    s.write_all(&f).unwrap();

    handler.set_acl(dropping());
    let query = Message::query(
        0x5151,
        Name::from_str("allowed.test").unwrap(),
        RecordType::A,
    )
    .try_encode()
    .unwrap();
    let block = hpack::encode_response(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", "/dns-query"),
        ("content-type", "application/dns-message"),
    ]);
    let mut f = Vec::new();
    frame::write_frame(&mut f, frame_type::HEADERS, flags::END_HEADERS, 1, &block);
    frame::write_frame(&mut f, frame_type::DATA, flags::END_STREAM, 1, &query);
    s.write_all(&f).unwrap();
    let started = Instant::now();
    let mut frames = Vec::new();
    while let Some((h, _)) = read_frame(&mut s) {
        frames.push(h.frame_type);
    }
    assert!(
        !frames.contains(&frame_type::HEADERS),
        "버리게 된 주소의 요청에 HTTP 상태를 보냈습니다: {frames:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "버리게 된 주소의 연결을 닫지 않고 붙들고 있었습니다"
    );
}

#[test]
fn what_has_no_answer_in_dns_is_a_bad_request_and_the_rest_a_dns_error() {
    let _alone = counting();
    let (tls, trust) = self_signed_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let l = serve(tls, native_handler(), ObliviousDoh::default());
    let query = onetdns_core::test_sockets::query(7, "allowed.test");
    let mut response = query.clone();
    response[2] |= 0x80;
    let mut malformed = query.clone();
    malformed[5] = 2;
    let refused = [
        ("dns_short_message", &query[..11]),
        ("dns_response_as_query", &response),
    ];
    for (stage, sent) in refused {
        let before = crate::testing::error_count("doh", stage);
        let (status, _) = doh_post(l.addr(), trust.clone(), "/dns-query", None, sent);
        assert_eq!(status, "400", "{stage}");
        let media = "application/dns-message";
        let (head, _) = https_post_h1(l.addr(), trust.clone(), media, sent);
        assert!(head.starts_with("HTTP/1.1 400"), "{stage}: {head}");
        assert_eq!(crate::testing::error_count("doh", stage), before + 2);
    }
    let (status, body) = doh_post(l.addr(), trust.clone(), "/dns-query", None, &malformed);
    assert_eq!(status, "200");
    let by_h1 = doh_post_h1(l.addr(), trust, &malformed);
    for body in [body, by_h1] {
        let answer = Message::parse(&body).unwrap().header;
        assert_eq!((answer.id, answer.rcode), (7, 1));
    }
}

fn doh(handler: Arc<NativeServer>) -> Doh {
    doh_serving(handler, ObliviousDoh::default())
}

fn doh_serving(handler: Arc<NativeServer>, oblivious: ObliviousDoh) -> Doh {
    Doh {
        service: http_service(handler, oblivious),
        dashboard: None,
    }
}

fn beside_a_dashboard() -> impl FnOnce(Arc<NativeServer>) -> Doh {
    let addr = ([127, 0, 0, 1], 443).into();
    let origin = onetdns_core::HttpsOrigin::parse("https://admin.example.com").unwrap();
    let mut generation = QueryHandler::build(onetdns_config::Config {
        control_listen_https: Some(addr),
        control_public_origins: vec![origin],
        listen_doh: vec![addr],
        tls_self_signed_host: Some("admin.example.com".to_string()),
        ..Default::default()
    });
    let dashboard = Some(generation.dashboard_at(addr));
    |handler| Doh {
        dashboard,
        ..doh(handler)
    }
}

#[test]
fn a_dashboard_request_that_stalls_on_a_doh_connection_is_told_so() {
    let (tls, config) = agreed(b"http/1.1");
    let mut session = session_with(tls, beside_a_dashboard(), Arc::new(Taking::default()));
    let mut client = client_handshake(&mut session, config).unwrap();
    let head =
        b"POST /v1/auth/login HTTP/1.1\r\nHost: admin.example.com\r\nContent-Length: 2\r\n\r\n";
    client.write_app(&mut session, head).unwrap();
    let by = session.queries.now() + MESSAGE_DEADLINE;
    assert_eq!(session.session.deadline(), Some(by));
    let cut = Some(ErrorKind::TimedOut);
    session.session.close(cut, &mut session.out);
    let told = client.read_app(&mut session).unwrap();
    assert!(told.starts_with(b"HTTP/1.1 408 "));
}

#[test]
fn the_dashboard_answers_over_http2_beside_doh() {
    let _alone = counting();
    let (tls, trust) = self_signed();
    let l = listen_with(tls, beside_a_dashboard(), native_handler());
    let get = |path| {
        let head = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "admin.example.com"),
            (":path", path),
        ];
        let (fields, body) = ask_h2(l.addr(), trust.clone(), None, &head, b"");
        let field = |name: &str| {
            let value = fields.get(name.as_bytes()).unwrap_or_default();
            String::from_utf8(value.to_vec()).unwrap()
        };
        assert_eq!(field("content-length"), body.len().to_string());
        assert_eq!(field("cache-control"), "no-store", "{path}");
        (field(":status"), field("content-type"), body)
    };
    let text = "text/plain; charset=utf-8".to_string();
    assert_eq!(
        get("/healthz"),
        ("200".into(), text.clone(), b"ok".to_vec())
    );
    let (status, kind, body) = get("/v1/auth");
    assert_eq!(
        (status.as_str(), kind.as_str()),
        ("200", "application/json")
    );
    let answered = String::from_utf8(body).unwrap();
    assert!(answered.contains("\"route\":\"https\""), "{answered}");
    let refused = b"Authentication required".to_vec();
    assert_eq!(get("/v1/zones"), ("401".into(), text, refused));
}

#[test]
fn a_session_says_what_a_web_request_pays_for_itself() {
    let mut h2 = frame::PREFACE.to_vec();
    frame::write_frame(&mut h2, frame_type::SETTINGS, 0, 0, &[]);
    let head = hpack::encode_response(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "admin.example.com"),
        (":path", "/v1/login"),
    ]);
    let mut h2_head = Vec::new();
    frame::write_frame(
        &mut h2_head,
        frame_type::HEADERS,
        flags::END_HEADERS,
        1,
        &head,
    );
    let h1 =
        b"POST /v1/login HTTP/1.1\r\nHost: admin.example.com\r\nContent-Length: 2\r\n".to_vec();
    for (alpn, greeting, head) in [
        (&b"http/1.1"[..], h1, b"\r\n".to_vec()),
        (b"h2", h2, h2_head),
    ] {
        let (tls, config) = agreed(alpn);
        let lane = Arc::new(Taking::default());
        let mut session = session_with(tls, beside_a_dashboard(), lane);
        let mut client = client_handshake(&mut session, config).unwrap();
        client.write_app(&mut session, &greeting).unwrap();
        let before = session.session.paid();
        client
            .write_app(&mut session, &head[..head.len() - 1])
            .unwrap();
        assert_eq!(session.session.paid(), before);
        client
            .write_app(&mut session, &head[head.len() - 1..])
            .unwrap();
        assert!(session.session.paid() > before, "{alpn:?}");
    }
}

fn agreed(alpn: &[u8]) -> (ServerConfig, ClientConfig) {
    let config = ClientConfig {
        alpn: vec![alpn.to_vec()],
        ..client_config()
    };
    (self_signed_alpn(vec![alpn.to_vec()]).0, config)
}

fn doh_session(alpn: &[u8], lane: Taking) -> (TestSession, ClientConfig) {
    let (tls, config) = agreed(alpn);
    (session_with(tls, doh, Arc::new(lane)), config)
}

#[test]
fn a_connection_fits_its_place_over_either_http() {
    let query = onetdns_core::test_sockets::query(7, "allowed.test");
    let block = hpack::encode_response(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", "/dns-query"),
        ("content-type", "application/dns-message"),
    ]);
    let mut h2 = frame::PREFACE.to_vec();
    frame::write_frame(&mut h2, frame_type::SETTINGS, 0, 0, &[]);
    frame::write_frame(&mut h2, frame_type::SETTINGS, flags::ACK, 0, &[]);
    frame::write_frame(&mut h2, frame_type::HEADERS, flags::END_HEADERS, 1, &block);
    frame::write_frame(&mut h2, frame_type::DATA, flags::END_STREAM, 1, &query);

    for (alpn, request, answer) in [(&b"http/1.1"[..], vec![], &[][..]), (b"h2", h2, &query)] {
        let (tls, config) = agreed(alpn);
        let service = tls_service(tls, doh, native_handler());
        let bytes = memory_per_connection(service, |mut stream| {
            let tls = client_handshake(&mut stream, config.clone()).unwrap();
            let mut client = TlsStream::new(tls, stream);
            client.write_all(&request).unwrap();
            let mut received = Vec::new();
            while !received.ends_with(answer) {
                let mut byte = [0];
                client.read_exact(&mut byte).unwrap();
                received.push(byte[0]);
            }
            client
        });
        let bytes = bytes + LONGER_SECRETS;
        assert!(bytes <= CONNECTION_BYTES, "{alpn:?}: {bytes}바이트");
    }
}

#[test]
fn a_client_whose_handshake_the_stop_interrupts_is_sent_away_after_it() {
    let (mut session, config) = doh_session(b"h2", Taking::default());
    session.session.stop(&mut session.out);
    assert!(session.out.is_empty());
    let tls = client_handshake(&mut session, config).unwrap();
    let mut s = TlsStream::new(tls, session);
    s.write_all(frame::PREFACE).unwrap();
    let mut kinds = Vec::new();
    while let Some((header, _)) = read_frame(&mut s) {
        kinds.push(header.frame_type);
    }
    assert!(kinds.contains(&frame_type::GOAWAY), "{kinds:?}");
}

#[test]
fn a_session_says_what_its_http2_connection_holds() {
    let (mut session, config) = doh_session(b"h2", Taking::default());
    let mut client = client_handshake(&mut session, config).unwrap();
    let mut greeting = frame::PREFACE.to_vec();
    frame::write_frame(&mut greeting, frame_type::SETTINGS, 0, 0, &[]);
    client.write_app(&mut session, &greeting).unwrap();
    let before = session.session.held();

    // Malformed, though the line enters the HPACK table.
    let block = b"\x40\x01n\x05value";
    let whole = flags::END_HEADERS | flags::END_STREAM;
    let mut request = Vec::new();
    frame::write_frame(&mut request, frame_type::HEADERS, whole, 1, block);
    client.write_app(&mut session, &request).unwrap();
    assert!(session.session.held() > before);
}

#[test]
fn an_http1_query_without_an_answer_ends_its_connection() {
    let lane = Taking {
        room: 1.into(),
        later: true,
    };
    let (mut session, config) = doh_session(b"http/1.1", lane);
    let mut client = client_handshake(&mut session, config).unwrap();
    session.out.clear();
    let query = onetdns_core::test_sockets::query(7, "allowed.test");
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        query.len()
    );
    let request = [head.as_bytes(), &query].concat();
    client.write_app(&mut session, &request).unwrap();
    assert_eq!((session.next, session.out.len()), (Next::End, 0));
    assert_eq!(session.session.answer(0, b"", &mut session.out), None);
    assert!(session.out.is_empty());
}

fn target_session(lane: Arc<dyn Handler>) -> (TlsStream<TestSession>, PublicConfig) {
    let key = TargetKey::new(PrivateKey::generate());
    let config = PublicConfig::from_configs(&key.configs()).unwrap();
    let protocol = |handler| doh_serving(handler, ObliviousDoh::target(key));
    let (tls, agreed) = agreed(b"h2");
    let mut session = session_with(tls, protocol, lane);
    let client = client_handshake(&mut session, agreed).unwrap();
    (TlsStream::new(client, session), config)
}

fn sealed_requests(messages: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let block = hpack::encode_response(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", "/dns-query"),
        ("content-type", onetdns_http2::ODOH_MEDIA_TYPE),
    ]);
    let mut request = frame::PREFACE.to_vec();
    frame::write_frame(&mut request, frame_type::SETTINGS, 0, 0, &[]);
    for (sid, message) in messages {
        let (head, data) = (flags::END_HEADERS, flags::END_STREAM);
        frame::write_frame(&mut request, frame_type::HEADERS, head, *sid, &block);
        frame::write_frame(&mut request, frame_type::DATA, data, *sid, message);
    }
    request
}

#[test]
fn a_sealed_query_without_an_answer_ends_only_its_stream() {
    let listed = vec!["127.0.0.0/8".parse().unwrap()];
    let dropping = native_handler_with(IpAcl::allow_all().with_drop(listed));
    let later = Taking {
        room: 1.into(),
        later: true,
    };
    let lanes: [(Arc<dyn Handler>, bool); 2] = [(dropping, false), (Arc::new(later), true)];
    for (lane, waits) in lanes {
        let (mut s, config) = target_session(lane);
        let query = onetdns_core::test_sockets::query(7, "allowed.test");
        let (message, _) = config.seal_query(&query).unwrap();
        s.write_all(&sealed_requests(&[(1, message)])).unwrap();
        let session = s.inner_mut();
        assert_eq!(session.next, Next::Input);
        if waits {
            assert_eq!(session.session.answer(1, b"", &mut session.out), None);
        }
        let frames = std::iter::from_fn(|| read_frame(&mut s));
        let told: Vec<_> = frames
            .map(|(header, _)| (header.frame_type, header.stream_id))
            .filter(|(kind, _)| ![frame_type::SETTINGS, frame_type::WINDOW_UPDATE].contains(kind))
            .collect();
        assert_eq!(told, [(frame_type::RST_STREAM, 1)], "waits: {waits}");
    }
}

#[test]
fn a_sealed_message_that_is_no_query_is_a_bad_request() {
    let mut answer = onetdns_core::test_sockets::query(7, "allowed.test");
    answer[2] |= 0x80;
    for sealed in [&[0; 11][..], &answer] {
        let (mut s, config) = target_session(native_handler());
        let (message, _) = config.seal_query(sealed).unwrap();
        s.write_all(&sealed_requests(&[(1, message)])).unwrap();
        let mut frames = std::iter::from_fn(|| read_frame(&mut s));
        let (_, head) = frames
            .find(|(header, _)| header.frame_type == frame_type::HEADERS)
            .unwrap();
        let mut fields = onetdns_http2::Fields::default();
        let mut decoder = hpack::Decoder::new(4096);
        decoder
            .decode(&head, &mut Vec::new(), |line| {
                fields.push(line.name, line.value)
            })
            .unwrap();
        assert_eq!(fields.get(b":status"), Some(&b"400"[..]), "{sealed:?}");
    }
}

#[test]
fn a_transfer_behind_a_proxy_is_refused() {
    let (mut s, config) = target_session(native_handler());
    let zone = Name::from_str("allowed.test").unwrap();
    let transfer = Message::query(7, zone, RecordType(252));
    let (message, pending) = config.seal_query(&transfer.try_encode().unwrap()).unwrap();
    s.write_all(&sealed_requests(&[(1, message)])).unwrap();
    let mut frames = std::iter::from_fn(|| read_frame(&mut s));
    let (_, sealed) = frames
        .find(|(header, _)| header.frame_type == frame_type::DATA)
        .unwrap();
    let answer = Message::parse(&pending.open_response(&sealed).unwrap()).unwrap();
    assert_eq!((answer.header.id, answer.header.rcode), (7, 5));
}

const RELAYED: &[u8] = b"POST /dns-query?targethost=odoh.example&targetpath=/q HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/oblivious-dns-message\r\nContent-Length: 6\r\n\r\nsealed";

fn relaying_handler() -> Arc<NativeServer> {
    let handler = native_handler();
    let cfg = Config {
        odoh_proxy_targets: vec!["https://odoh.example/q".into()],
        ..Config::default()
    };
    handler.relay_to(&cfg, TrustStore::system());
    handler
}

#[test]
fn a_relay_the_lane_has_no_room_for_waits_on_its_connection() {
    let lane = Arc::new(Taking {
        later: true,
        ..Taking::default()
    });
    let (tls, agreed) = agreed(b"http/1.1");
    let mut session = session_with(tls, |_| doh(relaying_handler()), lane.clone());
    let mut client = client_handshake(&mut session, agreed).unwrap();
    session.out.clear();
    client.write_app(&mut session, RELAYED).unwrap();
    assert_eq!((session.next, session.out.len()), (Next::Room, 0));
    lane.room.store(1, std::sync::atomic::Ordering::Relaxed);
    session.receive(b"");
    assert_eq!(lane.room.load(std::sync::atomic::Ordering::Relaxed), 0);
    let relayed = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nopened";
    session.session.answer(0, relayed, &mut session.out);
    let answer = client.read_app(&mut session).unwrap();
    assert!(answer.ends_with(b"\r\n\r\nopened"));
}

#[test]
fn relays_pass_admission_before_anything_is_sent() {
    let here = || vec!["127.0.0.0/8".parse().unwrap()];
    let dropping = |on: &NativeServer| on.set_acl(IpAcl::allow_all().with_drop(here()));
    let denying = |on: &NativeServer| on.set_acl(IpAcl::new(vec![], here(), true));
    let throttling = |on: &NativeServer| on.set_limiters(vec![Arc::new(AlwaysThrottle)]);
    let changes: [(&dyn Fn(&NativeServer), _); 3] = [
        (&dropping, None),
        (&denying, Some("403")),
        (&throttling, Some("429")),
    ];
    for (change, told) in changes {
        let handler = relaying_handler();
        let (tls, agreed) = agreed(b"http/1.1");
        let mut session = session_with(tls, |_| doh(handler.clone()), handler.clone());
        let mut client = client_handshake(&mut session, agreed).unwrap();
        change(&handler);
        session.out.clear();
        client.write_app(&mut session, RELAYED).unwrap();
        assert_eq!(session.next, Next::End);
        let status = (!session.out.is_empty()).then(|| {
            let answer = client.read_app(&mut session).unwrap();
            let answer = String::from_utf8(answer).unwrap();
            answer.split(' ').nth(1).unwrap().to_string()
        });
        assert_eq!(status.as_deref(), told);
    }
}

#[test]
fn each_sealed_query_is_opened_once_and_in_a_turn_of_its_own() {
    let lane = Arc::new(Taking::default());
    let (mut s, config) = target_session(lane.clone());
    let query = onetdns_core::test_sockets::query(7, "allowed.test");
    let (messages, pending): (Vec<_>, Vec<_>) = [1, 3]
        .map(|sid| {
            let (message, pending) = config.seal_query(&query).unwrap();
            ((sid, message), (sid, pending))
        })
        .into_iter()
        .unzip();
    let request = sealed_requests(&messages);

    s.inner_mut().queries.turn = false;
    s.write_all(&request).unwrap();
    assert_eq!(s.inner_mut().next, Next::Handshake);
    let sealed = s.inner_mut().session.held();
    s.inner_mut().queries.turn = true;
    assert_eq!(s.inner_mut().receive(b""), Next::Room);
    let held = s.inner_mut().session.held();
    assert!(held >= sealed + query.len());
    s.inner_mut().queries.turn = false;
    lane.room.store(2, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(s.inner_mut().receive(b""), Next::Handshake);
    assert!(s.inner_mut().session.held() < held);
    s.inner_mut().queries.turn = true;
    assert_eq!(s.inner_mut().receive(b""), Next::Input);

    let answers = std::iter::from_fn(|| read_frame(&mut s));
    let answers = answers.filter(|(header, _)| header.frame_type == frame_type::DATA);
    let answers: Vec<_> = answers.collect();
    assert_eq!(answers.len(), 2);
    for ((sid, pending), (header, sealed)) in pending.iter().zip(&answers) {
        assert_eq!(header.stream_id, *sid);
        assert_eq!(pending.open_response(sealed).unwrap(), query);
    }
}

#[test]
fn a_turn_opens_only_one_sealed_query() {
    let lane = Arc::new(Taking::default());
    lane.room.store(2, std::sync::atomic::Ordering::Relaxed);
    let (mut s, config) = target_session(lane);
    let query = onetdns_core::test_sockets::query(7, "allowed.test");
    let messages = [1, 3].map(|sid| (sid, config.seal_query(&query).unwrap().0));

    s.inner_mut().queries.turn = true;
    s.write_all(&sealed_requests(&messages)).unwrap();
    assert_eq!(s.inner_mut().next, Next::Handshake);
    assert_eq!(s.inner_mut().receive(b""), Next::Input);
}

#[test]
fn a_stopped_listener_sends_its_h2_clients_away_before_it_closes() {
    let (tls, trust) = self_signed();
    let mut l = serve(tls, native_handler(), ObliviousDoh::default());
    let mut tcp = TcpStream::connect(l.addr()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let config = ClientConfig {
        server_name: "dns.test".into(),
        roots: Some(trust),
        alpn: vec![b"h2".to_vec()],
        ..Default::default()
    };
    let conn = client_handshake(&mut tcp, config).unwrap();
    let mut s = TlsStream::new(conn, tcp);
    let mut hello = frame::PREFACE.to_vec();
    frame::write_frame(&mut hello, frame_type::SETTINGS, 0, 0, &[]);
    s.write_all(&hello).unwrap();
    for _ in 0..2 {
        assert_eq!(
            read_frame(&mut s).unwrap().0.frame_type,
            frame_type::SETTINGS
        );
    }
    l.drain();
    let mut rest = Vec::new();
    s.read_to_end(&mut rest)
        .expect("close_notify 없이 연결을 닫았습니다");
    let mut told = Vec::new();
    let mut rest = &rest[..];
    while let Some((header, payload)) = read_frame(&mut rest) {
        told.push((header.frame_type, payload));
    }
    let kinds: Vec<u8> = told.iter().map(|(kind, _)| *kind).collect();
    let expected = [frame_type::GOAWAY, frame_type::PING, frame_type::GOAWAY];
    assert_eq!(kinds, expected);
    assert_eq!(told[0].1[..4], 0x7fff_ffff_u32.to_be_bytes());
    assert_eq!(told[2].1[..4], [0; 4]);
}
