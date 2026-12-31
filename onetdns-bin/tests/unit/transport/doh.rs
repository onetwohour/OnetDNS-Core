use super::*;
use std::net::SocketAddr;
use std::net::TcpStream;
use std::time::Duration;

use onetdns_core::admission::CONNECTION_BYTES;
use onetdns_runtime::stream::{StreamListener, TestSession, MESSAGE_DEADLINE};
use onetdns_runtime::Handler;
use onetdns_tls::ServerConfig;

use super::super::testing::{
    client_config, counting, listen_with, memory_per_connection, session_with, tls_service, Taking,
    LONGER_SECRETS,
};

fn serve(
    tls: ServerConfig,
    handler: Arc<NativeServer>,
    oblivious: Option<Arc<ObliviousDoh>>,
) -> StreamListener {
    let doh = |handler| Doh {
        oblivious,
        ..doh(handler)
    };
    listen_with(tls, doh, handler)
}

fn freshness_of(message: &Message) -> u32 {
    http_freshness_secs(&message.try_encode().unwrap())
}

fn soa(minimum: u32) -> onetdns_proto::RData {
    onetdns_proto::RData::Soa(Box::new(onetdns_proto::Soa {
        mname: onetdns_proto::Name::from_str("ns.example.com").unwrap(),
        rname: onetdns_proto::Name::from_str("hostmaster.example.com").unwrap(),
        serial: 1,
        refresh: 7200,
        retry: 3600,
        expire: 1_209_600,
        minimum,
    }))
}

#[test]
fn http_freshness_never_outlives_the_dns_answer() {
    let name = onetdns_proto::Name::from_str("host.example.com").unwrap();

    let mut positive = Message::default();
    positive.answers.push(onetdns_proto::Record::new(
        name.clone(),
        900,
        onetdns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 1)),
    ));
    positive.answers.push(onetdns_proto::Record::new(
        name.clone(),
        120,
        onetdns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 2)),
    ));
    assert_eq!(freshness_of(&positive), 120, "답변부 최소 TTL");

    let mut negative = Message::default();
    negative
        .authorities
        .push(onetdns_proto::Record::new(name.clone(), 3600, soa(300)));
    assert_eq!(freshness_of(&negative), 300, "SOA MINIMUM을 넘지 못한다");

    let mut shorter_soa_ttl = Message::default();
    shorter_soa_ttl
        .authorities
        .push(onetdns_proto::Record::new(name.clone(), 60, soa(300)));
    assert_eq!(freshness_of(&shorter_soa_ttl), 60);

    let mut beside_ns = negative.clone();
    let ns = onetdns_proto::RData::Ns(name.clone());
    beside_ns
        .authorities
        .push(onetdns_proto::Record::new(name.clone(), 5, ns));
    assert_eq!(
        freshness_of(&beside_ns),
        300,
        "NS 는 부정 응답의 수명이 아니다"
    );

    let mut behind_alias = Message::default();
    behind_alias.answers.push(onetdns_proto::Record::new(
        name.clone(),
        120,
        onetdns_proto::RData::Cname(onetdns_proto::Name::from_str("gone.example.com").unwrap()),
    ));
    behind_alias
        .authorities
        .push(onetdns_proto::Record::new(name, 3600, soa(5)));
    assert_eq!(
        freshness_of(&behind_alias),
        5,
        "별칭 뒤 부정 응답도 SOA MINIMUM 을 넘지 못한다"
    );

    assert_eq!(
        freshness_of(&Message::default()),
        0,
        "근거가 없으면 신선하다고 말하지 않는다"
    );
}
use std::io::{Read, Write};

use onetdns_core::BlockResponse;
use onetdns_filter::{build_from_str, SharedFilter};
use onetdns_forward::odoh::{PublicConfig, Relay, TargetKey};
use onetdns_forward::ohttp::{GatewayKey, KeyConfig};
use onetdns_forward::Forwarder;
use onetdns_http2::frame::{self, flags, frame_type, FrameHeader};
use onetdns_http2::hpack;
use onetdns_proto::{Message, Name as ApName, RData as ApRData, RecordType};
use onetdns_security::IpAcl;
use onetdns_tls::hpke::PrivateKey;
use onetdns_tls::{client_handshake, ClientCert, ClientConfig, TlsStream, TrustStore};

use crate::generation::testing::QueryHandler;
use crate::native::Base;
use crate::testing::{upstream_answering, CertifiedClient, CertifiedClients, PathTokens};

fn native_handler() -> Arc<NativeServer> {
    native_handler_with(Arc::new(IpAcl::allow_all()))
}

fn native_handler_with(acl: Arc<dyn onetdns_core::AccessControl>) -> Arc<NativeServer> {
    let engine = build_from_str("||blocked.test^\n", "", BlockResponse::NxDomain);
    Arc::new(NativeServer::over(
        Arc::new(SharedFilter::from_pointee(engine)),
        acl,
        vec![],
        Base::from(Forwarder::new(
            vec![upstream_answering([9, 9, 9, 9].into())],
            Duration::from_secs(2),
        )),
        60,
    ))
}

fn self_signed() -> (ServerConfig, Arc<TrustStore>) {
    self_signed_alpn(vec![b"h2".to_vec()])
}

fn self_signed_alpn(alpn: Vec<Vec<u8>>) -> (ServerConfig, Arc<TrustStore>) {
    let (certs, key) = onetdns_transport::self_signed_material("dns.test").unwrap();
    let cert_der = certs[0].clone();
    let key_der = key.clone();
    let trust = Arc::new(TrustStore::from_ders([cert_der.as_slice()]));
    let cfg = ServerConfig::from_pkcs8(cert_der, &key_der)
        .unwrap()
        .with_alpn(alpn);
    (cfg, trust)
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
    client_cert: Option<&ClientCert>,
    query: &[u8],
) -> (String, Vec<u8>) {
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let cfg = ClientConfig {
        server_name: "dns.test".into(),
        verify_name: true,
        roots: Some(trust.clone()),
        alpn: vec![b"h2".to_vec()],
        client_cert: client_cert.cloned(),
        ..Default::default()
    };
    let conn = client_handshake(&mut tcp, cfg).expect("클라 핸드셰이크");
    assert_eq!(conn.alpn(), Some(b"h2".as_slice()), "h2 협상");
    let mut s = TlsStream::new(conn, tcp);

    s.write_all(frame::PREFACE).unwrap();
    let mut f = Vec::new();
    frame::write_frame(&mut f, frame_type::SETTINGS, 0, 0, &[]);
    s.write_all(&f).unwrap();

    let block = hpack::encode_response(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.test"),
        (":path", path),
        ("content-type", "application/dns-message"),
    ]);
    let mut f = Vec::new();
    frame::write_frame(&mut f, frame_type::HEADERS, flags::END_HEADERS, 1, &block);
    frame::write_frame(&mut f, frame_type::DATA, flags::END_STREAM, 1, query);
    s.write_all(&f).unwrap();

    let mut body = Vec::new();
    let mut status = String::new();
    let mut dec = hpack::Decoder::new(4096);
    let mut hs = onetdns_http2::Fields::default();
    while let Some((h, payload)) = read_frame(&mut s) {
        match h.frame_type {
            frame_type::HEADERS => {
                dec.decode(&payload, &mut hs, |_| true).unwrap();
                if let Some(value) = hs.get(b":status") {
                    status = String::from_utf8_lossy(value).into_owned();
                }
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
    (status, body)
}

#[test]
fn a_path_token_names_the_doh_client_only_while_a_client_entry_lists_it() {
    let (tls, trust) = self_signed();
    let l = serve(tls, PathTokens::server(), None);
    let query = crate::testing::query(0, PathTokens::BLOCKED);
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
    let l = serve(tls, handler, None);

    let query = Message::query(
        0x7777,
        ApName::from_str("allowed.test").unwrap(),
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
        ApRData::A(ip) => assert_eq!(*ip, std::net::Ipv4Addr::new(9, 9, 9, 9)),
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
    let l = serve(tls, clients.server(), None);
    let post = |path: &str, name: &str, client: &CertifiedClient| {
        let query = Message::query(0, ApName::from_str(name).unwrap(), RecordType::A);
        let query = query.try_encode().unwrap();
        doh_post(l.addr(), trust.clone(), path, Some(&client.cert), &query)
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

fn odoh_target() -> Arc<ObliviousDoh> {
    let key = TargetKey::new(PrivateKey::generate());
    Arc::new(ObliviousDoh::target(key))
}

fn https_h1(addr: SocketAddr, trust: Arc<TrustStore>, req: &[u8]) -> (String, Vec<u8>) {
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let cfg = ClientConfig {
        server_name: "dns.test".into(),
        verify_name: true,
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
    let l = serve(tls, native_handler(), None);
    let query = Message::query(7, ApName::from_str("allowed.test").unwrap(), RecordType::A)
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
        verify_name: true,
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
    let l = serve(tls, native_handler(), Some(odoh_target()));

    let get =
        b"GET /.well-known/odohconfigs HTTP/1.1\r\nHost: dns.test\r\nConnection: close\r\n\r\n";
    let (head, configs) = https_h1(l.addr(), trust.clone(), get);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let config = PublicConfig::from_configs(&configs).unwrap();

    let ask = |name: &str, id: u16| {
        let query = Message::query(id, ApName::from_str(name).unwrap(), RecordType::A);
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
        ApRData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
    ));
    let blocked = ask("blocked.test", 0x6262);
    assert_eq!(
        blocked.header.rcode,
        onetdns_proto::ResponseCode::NXDomain.0
    );

    let other_key = TargetKey::new(PrivateKey::generate());
    let stale = PublicConfig::from_configs(&other_key.configs()).unwrap();
    let query = Message::query(1, ApName::from_str("allowed.test").unwrap(), RecordType::A);
    let (message, _) = stale.seal_query(&query.try_encode().unwrap()).unwrap();
    let (head, _) = https_post_h1(l.addr(), trust, onetdns_http2::ODOH_MEDIA_TYPE, &message);
    assert!(
        head.starts_with("HTTP/1.1 401"),
        "a query for another key tells the client to refetch: {head}"
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn ohttp_requests_resolve_through_the_doh_listener() {
    use onetdns_http2::bhttp::{Control, Message as Bhttp};

    let (tls, trust) = self_signed_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let gateway = ObliviousDoh::gateway(GatewayKey::new(PrivateKey::generate()));
    let l = serve(tls, native_handler(), Some(Arc::new(gateway)));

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
        let dns = (&b"content-type"[..], &b"application/dns-message"[..]);
        let fields = (method == "POST").then_some(dns).into_iter().collect();
        let request = Bhttp {
            control: Control::Request {
                method: method.as_bytes().to_vec(),
                scheme: b"https".to_vec(),
                authority: b"dns.test".to_vec(),
                path: path.into_bytes(),
            },
            fields,
            content,
        };
        let (encapsulated, client) = KeyConfig::from_keys(&keys)
            .unwrap()
            .encapsulate(&request.encode(1))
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
        let plaintext = client.open_response(&body).unwrap();
        assert_eq!(plaintext.len() % 468, 0, "the answer is padded");
        Bhttp::decode(&plaintext).unwrap()
    };
    let ask = |name: &str, id: u16| {
        let query = Message::query(id, ApName::from_str(name).unwrap(), RecordType::A);
        let response = send("POST", "/dns-query".into(), query.try_encode().unwrap());
        assert_eq!(response.control, Control::Response(200));
        Message::parse(&response.content).unwrap()
    };
    let allowed = ask("allowed.test", 0x7171);
    assert_eq!(allowed.header.id, 0x7171);
    assert!(matches!(
        allowed.answers[0].rdata,
        ApRData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
    ));
    let blocked = ask("blocked.test", 0x7272);
    assert_eq!(
        blocked.header.rcode,
        onetdns_proto::ResponseCode::NXDomain.0
    );

    let query = Message::query(
        0x7373,
        ApName::from_str("allowed.test").unwrap(),
        RecordType::A,
    );
    let by_get = send(
        "GET",
        format!(
            "/dns-query?dns={}",
            crate::tls_material::acme::b64url(&query.try_encode().unwrap())
        ),
        Vec::new(),
    );
    assert_eq!(by_get.control, Control::Response(200));
    assert_eq!(Message::parse(&by_get.content).unwrap().header.id, 0x7373);

    let mut update = query.clone();
    update.header.opcode = 5;
    let refused = send("POST", "/dns-query".into(), update.try_encode().unwrap());
    assert_eq!(refused.control, Control::Response(200));
    assert_eq!(
        Message::parse(&refused.content).unwrap().header.rcode,
        onetdns_proto::ResponseCode::Refused.0
    );
    let elsewhere = send("POST", "/other".into(), query.try_encode().unwrap());
    assert_eq!(elsewhere.control, Control::Response(404));
    let at_root = send("POST", "/".into(), query.try_encode().unwrap());
    assert_eq!(at_root.control, Control::Response(200));
    assert_eq!(Message::parse(&at_root.content).unwrap().header.id, 0x7373);

    let stale = GatewayKey::new(PrivateKey::generate());
    let (encapsulated, _) = KeyConfig::from_keys(stale.keys())
        .unwrap()
        .encapsulate(b"request")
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
    let target = serve(tls.clone(), native_handler(), Some(odoh_target()));
    let listed = format!("https://{}/dns-query#dns.test", target.addr());
    let serve_proxy = |acl: Arc<dyn onetdns_core::AccessControl>| {
        serve(
            tls.clone(),
            native_handler_with(acl),
            Some(Arc::new(ObliviousDoh::proxy(
                Relay::with_trust(trust.clone()),
                &[&listed],
            ))),
        )
    };
    let proxy = serve_proxy(Arc::new(IpAcl::allow_all()));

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
        ApName::from_str("allowed.test").unwrap(),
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
            ApRData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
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
        "dns.test",
        onetdns_forward::odoh::proxy_request_path(
            "/dns-query",
            &target.addr().to_string(),
            "/dns-query",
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
        ApRData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
    ));

    let denying = serve_proxy(Arc::new(IpAcl::new(
        vec![],
        vec!["127.0.0.0/8".parse().unwrap()],
        true,
    )));
    let (head, _, _) = send(denying.addr(), &relayed_path, &config);
    assert!(
        head.starts_with("HTTP/1.1 403"),
        "the ACL applies to relays: {head}"
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn ohttp_relay_passes_requests_to_its_gateway() {
    use onetdns_http2::bhttp::{Control, Message as Bhttp};

    let (tls, trust) = self_signed_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let key = GatewayKey::new(PrivateKey::generate());
    let keys = key.keys().to_vec();
    let service = Some(Arc::new(ObliviousDoh::gateway(key)));
    let gateway = serve(tls.clone(), native_handler(), service);
    let resource = format!(
        "https://{}{}#dns.test",
        gateway.addr(),
        onetdns_http2::OHTTP_GATEWAY_PATH
    );
    let serve_relay = |acl: Arc<dyn onetdns_core::AccessControl>| {
        serve(
            tls.clone(),
            native_handler_with(acl),
            Some(Arc::new(ObliviousDoh {
                ohttp_relays: vec![("/relay".into(), Destination::new(&resource).unwrap())],
                ..ObliviousDoh::relaying_by(Relay::with_trust(trust.clone()))
            })),
        )
    };
    let relay = serve_relay(Arc::new(IpAcl::allow_all()));

    let query = Message::query(
        0x7171,
        ApName::from_str("allowed.test").unwrap(),
        RecordType::A,
    );
    let request = Bhttp {
        control: Control::Request {
            method: b"POST".to_vec(),
            scheme: b"https".to_vec(),
            authority: b"dns.test".to_vec(),
            path: b"/dns-query".to_vec(),
        },
        fields: [(&b"content-type"[..], &b"application/dns-message"[..])]
            .into_iter()
            .collect(),
        content: query.try_encode().unwrap(),
    }
    .encode(1);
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
        let response = Bhttp::decode(&client.open_response(&body).unwrap()).unwrap();
        assert_eq!(response.control, Control::Response(200));
        let answer = Message::parse(&response.content).unwrap();
        assert_eq!(answer.header.id, 0x7171);
        assert!(matches!(
            answer.answers[0].rdata,
            ApRData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
        ));
    }

    // The certificate does not cover an IP, so the TLS name is given apart.
    let upstream = onetdns_forward::Upstream::ohttp(
        relay.addr(),
        "dns.test",
        "/relay",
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
        ApRData::A(ip) if ip == std::net::Ipv4Addr::new(9, 9, 9, 9)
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

    let denying = serve_relay(Arc::new(IpAcl::new(
        vec![],
        vec!["127.0.0.0/8".parse().unwrap()],
        true,
    )));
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
    let l = serve(tls, handler, None);

    let query = Message::query(
        0x4242,
        ApName::from_str("allowed.test").unwrap(),
        RecordType::A,
    );
    let resp_bytes = doh_post_h1(l.addr(), trust, &query.try_encode().unwrap());
    let resp = Message::parse(&resp_bytes).unwrap();
    assert_eq!(resp.header.id, 0x4242);
    assert_eq!(resp.answers.len(), 1, "A 레코드 1개");
}

#[test]
fn doh_drops_listed_clients_without_an_http_status() {
    let dropping = || -> Arc<dyn onetdns_core::AccessControl> {
        Arc::new(IpAcl::allow_all().with_drop(vec!["127.0.0.0/8".parse().unwrap()]))
    };
    let acl = Arc::new(crate::native::config::DynamicAccessControl::new(dropping()));
    let (tls, trust) = self_signed();
    let l = serve(tls, native_handler_with(acl.clone()), None);
    let cfg = ClientConfig {
        server_name: "dns.test".into(),
        verify_name: true,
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

    acl.replace(Arc::new(IpAcl::allow_all()));
    let mut tcp = connect();
    let conn = client_handshake(&mut tcp, cfg).expect("허용한 주소와 핸드셰이크하지 못했습니다");
    let mut s = TlsStream::new(conn, tcp);
    let mut f = Vec::new();
    f.extend_from_slice(frame::PREFACE);
    frame::write_frame(&mut f, frame_type::SETTINGS, 0, 0, &[]);
    s.write_all(&f).unwrap();

    acl.replace(dropping());
    let query = Message::query(
        0x5151,
        ApName::from_str("allowed.test").unwrap(),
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
    let l = serve(tls, native_handler(), None);
    let query = crate::testing::query(7, "allowed.test");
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
    Doh {
        handler,
        path: "/dns-query".to_string(),
        oblivious: None,
        dashboard: None,
    }
}

#[test]
fn a_dashboard_request_that_stalls_on_a_doh_connection_is_told_so() {
    let addr = ([127, 0, 0, 1], 443).into();
    let origin = "https://admin.example.com";
    let mut generation = QueryHandler::build(onetdns_config::Config {
        control_listen_https: Some(addr),
        control_public_origins: vec![onetdns_core::HttpsOrigin::parse(origin).unwrap()],
        listen_doh: vec![addr],
        tls_self_signed_host: Some("admin.example.com".to_string()),
        ..Default::default()
    });
    let dashboard = Some(generation.dashboard_at(addr));
    let shared = |handler| Doh {
        dashboard,
        ..doh(handler)
    };
    let (tls, config) = agreed(b"http/1.1");
    let mut session = session_with(tls, shared, Arc::new(Taking::default()));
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
    let query = crate::testing::query(7, "allowed.test");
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
    let query = crate::testing::query(7, "allowed.test");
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
    let service = Arc::new(ObliviousDoh::target(key));
    let protocol = |handler| Doh {
        oblivious: Some(service),
        ..doh(handler)
    };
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
    let dropping = native_handler_with(Arc::new(IpAcl::allow_all().with_drop(listed)));
    let later = Taking {
        room: 1.into(),
        later: true,
    };
    let lanes: [(Arc<dyn Handler>, bool); 2] = [(dropping, false), (Arc::new(later), true)];
    for (lane, waits) in lanes {
        let (mut s, config) = target_session(lane);
        let query = crate::testing::query(7, "allowed.test");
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
    let mut answer = crate::testing::query(7, "allowed.test");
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
        decoder.decode(&head, &mut fields, |_| true).unwrap();
        assert_eq!(fields.get(b":status"), Some(&b"400"[..]), "{sealed:?}");
    }
}

#[test]
fn a_transfer_behind_a_proxy_is_refused() {
    let (mut s, config) = target_session(native_handler());
    let zone = ApName::from_str("allowed.test").unwrap();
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

#[test]
fn relays_pass_admission_before_anything_is_sent() {
    struct Throttled;
    impl onetdns_core::RateLimiter for Throttled {
        fn check(&self, _: &onetdns_core::ClientInfo) -> onetdns_core::RateDecision {
            onetdns_core::RateDecision::Throttle
        }

        fn refund(&self, _: &onetdns_core::ClientInfo) {}
    }

    #[derive(Default)]
    struct BlockedSince(std::sync::atomic::AtomicBool);
    impl onetdns_core::AccessControl for BlockedSince {
        fn check(&self, _: &onetdns_core::ClientInfo) -> onetdns_core::AclDecision {
            onetdns_core::AclDecision::Drop(onetdns_core::DropReason::DropList)
        }

        fn drops(&self, _: std::net::IpAddr) -> Option<onetdns_core::DropReason> {
            let blocked = self.0.swap(true, std::sync::atomic::Ordering::Relaxed);
            blocked.then_some(onetdns_core::DropReason::DropList)
        }
    }

    let here = vec!["127.0.0.0/8".parse().unwrap()];
    let mut throttled = Arc::into_inner(native_handler()).unwrap();
    throttled.rate_limiters = vec![Arc::new(Throttled)];
    let denying = Arc::new(IpAcl::new(vec![], here, true));
    for (handler, told) in [
        (native_handler_with(Arc::new(BlockedSince::default())), None),
        (native_handler_with(denying), Some("403")),
        (Arc::new(throttled), Some("429")),
    ] {
        let proxy = ObliviousDoh::proxy(Relay::default(), &["https://odoh.example/q"]);
        let protocol = |_| Doh {
            oblivious: Some(Arc::new(proxy)),
            ..doh(handler)
        };
        let (tls, agreed) = agreed(b"http/1.1");
        let mut session = session_with(tls, protocol, Arc::new(Taking::default()));
        let mut client = client_handshake(&mut session, agreed).unwrap();
        session.out.clear();
        let request = b"POST /dns-query?targethost=odoh.example&targetpath=/q HTTP/1.1\r\nHost: dns.test\r\nContent-Type: application/oblivious-dns-message\r\nContent-Length: 6\r\n\r\nsealed";
        client.write_app(&mut session, request).unwrap();
        assert_eq!(session.next, Next::End);
        let status = (!session.out.is_empty()).then(|| {
            let answer = client.read_app(&mut session).unwrap();
            let answer = String::from_utf8(answer).unwrap();
            answer.split(' ').nth(1).unwrap().to_string()
        });
        assert_eq!(status.as_deref(), told);
        session.out.clear();
        let relayed = b"HTTP/1.1 200 OK\r\n\r\n";
        session.session.answer(0, relayed, &mut session.out);
        assert!(session.out.is_empty(), "relayed anyway: {told:?}");
    }
}

#[test]
fn a_message_being_relayed_counts_against_its_connection() {
    let proxy = ObliviousDoh::proxy(Relay::default(), &["https://127.0.0.1:1/q"]);
    let protocol = |_| Doh {
        oblivious: Some(Arc::new(proxy)),
        ..doh(native_handler())
    };
    let (tls, agreed) = agreed(b"http/1.1");
    let mut session = session_with(tls, protocol, Arc::new(Taking::default()));
    let mut client = client_handshake(&mut session, agreed).unwrap();
    let sealed = [0; 4096];
    let head = format!(
        "POST /dns-query?targethost=127.0.0.1:1&targetpath=/q HTTP/1.1\r\nHost: dns.test\r\nContent-Type: {}\r\nContent-Length: {}\r\n\r\n",
        onetdns_http2::ODOH_MEDIA_TYPE,
        sealed.len()
    );
    let request = [head.as_bytes(), &sealed].concat();
    client.write_app(&mut session, &request).unwrap();
    assert!(session.queries.in_flight() >= sealed.len());
}

#[test]
fn each_sealed_query_is_opened_once_and_in_a_turn_of_its_own() {
    let lane = Arc::new(Taking::default());
    let (mut s, config) = target_session(lane.clone());
    let query = crate::testing::query(7, "allowed.test");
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
    let query = crate::testing::query(7, "allowed.test");
    let messages = [1, 3].map(|sid| (sid, config.seal_query(&query).unwrap().0));

    s.inner_mut().queries.turn = true;
    s.write_all(&sealed_requests(&messages)).unwrap();
    assert_eq!(s.inner_mut().next, Next::Handshake);
    assert_eq!(s.inner_mut().receive(b""), Next::Input);
}

#[test]
fn a_stopped_listener_sends_its_h2_clients_away_before_it_closes() {
    let (tls, trust) = self_signed();
    let mut l = serve(tls, native_handler(), None);
    let mut tcp = TcpStream::connect(l.addr()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let config = ClientConfig {
        server_name: "dns.test".into(),
        verify_name: true,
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
