use super::*;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_sockets::free_addr;
use onetdns_core::test_threads::spawn;
use onetdns_core::test_time::WAIT;
use onetdns_core::HttpsOrigin;
use onetdns_runtime::stream::PlainDns;
use onetdns_tls::{ClientConfig, InsecureVerifier, TlsStream};

use super::super::testing::{control_request, Running};
use crate::testing::error_count;

#[test]
/// Windows opens IPv6 sockets IPv6-only unless told otherwise.
fn a_dashboard_on_the_unspecified_ipv6_address_accepts_ipv4() {
    if TcpListener::bind("[::1]:0").is_err() {
        return;
    }
    let any = "[::]:0".parse().unwrap();
    let mut listeners = Listeners::default();
    let listener = listeners.listen(Which::Https, any, |_| PlainDns::new(None));
    let port = listener.as_ref().unwrap().addr().port();
    assert!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok(),
        "[::] 로 연 관리 API 가 IPv4 연결을 받지 않습니다"
    );
}

#[test]
fn invalid_user_role_cannot_become_admin() {
    let mut cfg = Config::default();
    cfg.users.push(onetdns_config::UserConfig {
        name: "ops".to_string(),
        password_hash: "hash".into(),
        role: "administrator".to_string(),
    });
    assert!(build_user_creds(&cfg).is_err());
}

#[test]
fn a_released_management_socket_is_no_longer_read() {
    let control = free_addr();
    let mut cfg = Config::default();
    cfg.control_listen = Some(control);
    cfg.listen = vec![free_addr()];
    cfg.workers = 1;
    let shared = ServeShared::default();
    let generation = Running::serving(cfg, None, None, shared.clone());

    shared.control.release();
    shared.control.0.lock_recover().spare = SocketPool::default();
    assert!(
        TcpStream::connect_timeout(&control, Duration::from_secs(3)).is_err(),
        "the management API still listened after its release"
    );

    generation.stop().unwrap();
}

fn https_client(addr: SocketAddr, alpn: &[u8]) -> TlsStream<TcpStream> {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let config = ClientConfig {
        server_name: "admin.example.com".to_string(),
        roots: None,
        insecure_verifier: Some(InsecureVerifier::dangerously_disable_certificate_verification()),
        alpn: vec![alpn.to_vec()],
        ..Default::default()
    };
    let conn = onetdns_tls::client_handshake(&mut tcp, config).expect("TLS 핸드셰이크");
    TlsStream::new(conn, tcp)
}

fn https_answer(addr: SocketAddr, request: &str) -> String {
    let mut tls = https_client(addr, b"http/1.1");
    tls.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    tls.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn a_doh_address_shared_with_the_dashboard_serves_both() {
    use onetdns_http2::frame::{self, flags, frame_type, FrameHeader};

    let (shared, elsewhere) = (free_addr(), free_addr());
    let origin = "https://admin.example.com";
    let cfg = Config {
        control_listen_https: Some(shared),
        control_public_origins: vec![HttpsOrigin::parse(origin).unwrap()],
        tls_self_signed_host: Some("admin.example.com".to_string()),
        listen: vec![free_addr()],
        listen_doh: vec![shared, elsewhere],
        workers: 1,
        ..Config::default()
    };
    let generation = Running::serving(cfg, None, None, ServeShared::default());

    let auth = "GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n";
    let doh = "GET /dns-query HTTP/1.1\r\nHost: admin.example.com\r\n\r\n";
    for (request, status) in [(auth, "HTTP/1.1 200 OK"), (doh, "HTTP/1.1 400")] {
        for piece in [request.len(), 20] {
            let mut tls = https_client(shared, b"http/1.1");
            for part in request.as_bytes().chunks(piece) {
                tls.write_all(part).unwrap();
                std::thread::sleep(Duration::from_millis(10));
            }
            let mut response = String::new();
            tls.read_to_string(&mut response).unwrap();
            assert!(response.starts_with(status), "{response}");
        }
    }

    let (mut conn, mut tcp, _) = https_client(shared, b"http/1.1").into_parts();
    let mut records = Vec::new();
    let login = "POST /v1/auth/login HTTP/1.1\r\nHost: admin.example.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n";
    for part in [login, "{}"] {
        conn.seal(part.as_bytes(), &mut records).unwrap();
    }
    tcp.write_all(&records).unwrap();
    let mut tls = TlsStream::new(conn, tcp);
    let mut response = String::new();
    tls.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 4"), "{response}");

    let response = https_answer(elsewhere, auth);
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");

    let mut tls = https_client(shared, b"h2");
    let mut hello = frame::PREFACE.to_vec();
    frame::write_frame(&mut hello, frame_type::SETTINGS, 0, 0, &[]);
    let block = onetdns_http2::hpack::encode_response(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "admin.example.com"),
        (":path", "/v1/auth"),
    ]);
    let whole = flags::END_HEADERS | flags::END_STREAM;
    frame::write_frame(&mut hello, frame_type::HEADERS, whole, 1, &block);
    tls.write_all(&hello).unwrap();
    let mut body = Vec::new();
    loop {
        let mut header = [0; frame::FRAME_HEADER_LEN];
        tls.read_exact(&mut header).unwrap();
        let header = FrameHeader::parse(&header).unwrap();
        let mut payload = vec![0; header.length as usize];
        tls.read_exact(&mut payload).unwrap();
        if header.frame_type == frame_type::DATA {
            body.extend_from_slice(&payload);
        }
        if header.stream_id == 1 && header.has_flag(flags::END_STREAM) {
            break;
        }
    }
    let body = String::from_utf8(body).unwrap();
    assert!(body.contains("\"route\":\"https\""), "{body}");
    drop(tls);
    generation.stop().unwrap();
}

fn dashboard(addr: SocketAddr) -> TlsStream<TcpStream> {
    let mut tls = https_client(addr, b"http/1.1");
    let request = "GET /v1/dashboard/ws HTTP/1.1\r\nHost: admin.example.com\r\n\
         Upgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: onetdns.v1\r\n\
         Authorization: Bearer hot-apply-test-token-0123456789\r\n\r\n";
    tls.write_all(request.as_bytes()).unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        tls.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101 "));
    tls
}

fn close_code(mut dashboard: TlsStream<TcpStream>) -> u16 {
    let by = Instant::now() + Duration::from_secs(10);
    let (mut frames, mut piece) = (Vec::new(), [0; 4096]);
    loop {
        assert!(Instant::now() < by, "대시보드를 닫지 않았습니다");
        match dashboard.read(&mut piece).unwrap() {
            0 => break,
            len => frames.extend_from_slice(&piece[..len]),
        }
    }
    let mut rest = &frames[..];
    loop {
        let (opcode, len) = (rest[0] & 0xf, rest[1]);
        let (len, header) = match len {
            126 => (usize::from(u16::from_be_bytes([rest[2], rest[3]])), 4),
            127 => panic!("프레임이 너무 깁니다"),
            len => (usize::from(len), 2),
        };
        let payload = &rest[header..header + len];
        rest = &rest[header + len..];
        if opcode == 8 {
            assert!(rest.is_empty());
            return u16::from_be_bytes([payload[0], payload[1]]);
        }
    }
}

#[test]
fn a_generation_keeps_its_server_and_the_next_takes_the_socket_over() {
    let control = free_addr();
    let cfg = Config {
        control_listen: Some(control),
        listen: vec![free_addr()],
        workers: 1,
        ..Config::default()
    };
    let shared = ServeShared::default();
    let generation = Running::serving(cfg, None, None, shared.clone());
    let state = shared.control.0.lock_recover().serving[Which::Http as usize]
        .as_ref()
        .map(|serving| serving.state.clone())
        .unwrap();
    let next = Arc::new(AppState::clone(&state));
    let opened = |state: &Arc<AppState>| {
        let mut listeners = shared.control.0.lock_recover();
        listeners
            .open(Which::Http, control, state, PlainControl::new)
            .unwrap();
        let serving = listeners.serving[Which::Http as usize].as_ref();
        serving.unwrap().server.clone()
    };
    let first = opened(&state);
    assert!(Arc::ptr_eq(&first, &opened(&state)));
    let second = opened(&next);
    assert!(!Arc::ptr_eq(&first, &second));
    shared.control.release();
    assert!(!Arc::ptr_eq(&second, &opened(&next)));

    let shares = |state| {
        let (mut listeners, dashboard) = (shared.control.0.lock_recover(), Default::default());
        listeners.share(control, state, &dashboard);
        let serving = listeners.serving[Which::Https as usize].as_ref();
        serving.unwrap().server.clone()
    };
    let first = shares(&state);
    assert!(Arc::ptr_eq(&first, &shares(&state)));
    assert!(!Arc::ptr_eq(&first, &shares(&next)));
    generation.stop().unwrap();
}

#[test]
fn closing_waits_for_a_request_that_is_arriving() {
    let control = free_addr();
    let cfg = Config {
        control_listen: Some(control),
        listen: vec![free_addr()],
        workers: 1,
        ..Config::default()
    };
    let shared = ServeShared::default();
    let generation = Running::serving(cfg, None, None, shared.clone());
    let mut client = TcpStream::connect(control).unwrap();
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.write_all(b"GET /v1/auth HTTP/1.1\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(100));
    std::thread::scope(|scope| {
        let mut closing = spawn(scope, || shared.control.close());
        assert!(closing.sleeps(), "답하지 않고 닫았습니다");
        let rest = format!("Host: {control}\r\n\r\n");
        client.write_all(rest.as_bytes()).unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
        closing.thread.join().unwrap();
    });
    generation.stop().unwrap();
}

#[test]
fn dashboards_leave_a_listener_that_serves_them_no_more() {
    let (shared, own, control) = (free_addr(), free_addr(), free_addr());
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{}\"]\nworkers = 1\nbackend = \"forward\"\n\
         upstream_urls = [\"udp://192.0.2.1:53\"]\nlisten_doh = [\"{shared}\"]\n\
         tls_self_signed_host = \"admin.example.com\"\ncontrol_listen = \"{control}\"\n\
         control_listen_https = \"{shared}\"\n\
         control_public_origins = [\"https://admin.example.com\"]\n\
         control_token = \"hot-apply-test-token-0123456789\"\n",
        free_addr()
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();
    let generation = Running::serving(cfg, None, Some(path), ServeShared::default());

    let moves = |to| format!("control_listen_https = \"{to}\"\n");
    let restarts = "doh_path = \"/elsewhere\"\n".to_string();
    for (at, change) in [
        (shared, moves(own)),
        (own, moves(shared)),
        (shared, restarts),
    ] {
        let open = dashboard(at);
        let applied = control_request(control, "POST", "/v1/config/apply", &change);
        assert!(applied.starts_with("HTTP/1.1 200"), "{applied}");
        assert_eq!(close_code(open), 1001, "{at} 에서 {change}");
        if at == shared && change.contains(&own.to_string()) {
            let left = "GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n";
            let left = https_answer(shared, left);
            assert!(left.starts_with("HTTP/1.1 404 "), "{left}");
        }
    }
    let open = dashboard(shared);
    generation.stop().unwrap();
    assert_eq!(close_code(open), 1001, "서비스가 멈출 때");
}

#[test]
fn doh_joins_and_leaves_the_address_of_the_dashboard_in_one_change() {
    let (dashboard, elsewhere, control) = (free_addr(), free_addr(), free_addr());
    let root = ScratchDir::new();
    let path = root.join("OnetDNS.toml");
    let text = format!(
        "listen = [\"{}\"]\nworkers = 1\nbackend = \"forward\"\n\
         upstream_urls = [\"udp://192.0.2.1:53\"]\nlisten_doh = [\"{elsewhere}\"]\n\
         tls_self_signed_host = \"admin.example.com\"\ncontrol_listen = \"{control}\"\n\
         control_listen_https = \"{dashboard}\"\n\
         control_public_origins = [\"https://admin.example.com\"]\n\
         control_token = \"hot-apply-test-token-0123456789\"\n",
        free_addr()
    );
    std::fs::write(&path, &text).unwrap();
    let cfg = Config::from_toml_str(&text).unwrap();
    let generation = Running::serving(cfg, None, Some(path), ServeShared::default());

    let get = |path| {
        let request = format!("GET {path} HTTP/1.1\r\nHost: admin.example.com\r\n\r\n");
        let answer = https_answer(dashboard, &request);
        answer.lines().next().unwrap_or_default().to_string()
    };
    for (doh, status) in [
        (dashboard, "HTTP/1.1 400"),
        (elsewhere, "HTTP/1.1 401"),
        (dashboard, "HTTP/1.1 400"),
    ] {
        let change = format!("listen_doh = [\"{doh}\"]\n");
        let applied = control_request(control, "POST", "/v1/config/apply", &change);
        assert!(applied.starts_with("HTTP/1.1 200"), "{change}{applied}");
        assert_eq!(get("/v1/auth"), "HTTP/1.1 200 OK", "{change}");
        let answer = get("/dns-query");
        assert!(answer.starts_with(status), "{change}{answer}");
    }
    generation.stop().unwrap();
}

const SEVERAL_ENTRIES: &str = r#"
blocklist_urls = ["https://a.invalid/", "https://b.invalid/"]
disabled_blocklist_urls = ["https://a.invalid/", "https://b.invalid/"]
block_rules = ["||a.test^", "||b.test^"]
allow_rules = ["||c.test^", "||d.test^"]
refused_domains = ["e.test", "f.test"]
acl_allow = ["127.0.0.0/8", "192.0.2.0/24"]
upstream_urls = ["udp://127.0.0.1:9", "udp://127.0.0.2:9"]
rewrites = [{ domain = "g.test", answer = "192.0.2.1" }, { domain = "h.test", answer = "192.0.2.2" }]
clients = [{ name = "one", ids = ["192.0.2.3"] }, { name = "two", ids = ["192.0.2.4", "192.0.2.5"] }]
"#;

#[test]
fn every_listing_is_json_whatever_it_has_to_list() {
    for entries in ["", SEVERAL_ENTRIES] {
        let control = free_addr();
        let text = format!(
            "listen = [\"{}\"]\ncontrol_listen = \"{control}\"\nworkers = 1\n\
             control_token = \"hot-apply-test-token-0123456789\"\n{entries}",
            free_addr()
        );
        let cfg = onetdns_config::Config::from_toml_str(&text).unwrap();
        let generation = Running::serving(cfg, None, None, ServeShared::default());
        for path in [
            "access",
            "audit",
            "backup",
            "clients",
            "config",
            "config/effective",
            "config/schema",
            "config/status",
            "dhcp/leases",
            "dhcp/static",
            "filter/report",
            "filter/rules",
            "filter/sources",
            "filter/subscriptions",
            "filter/top-rules",
            "jobs",
            "listeners",
            "metrics",
            "queries",
            "querylog/search",
            "rewrites",
            "services",
            "stats",
            "stats/history/300",
            "tokens",
            "top",
            "upstreams",
            "upstreams/authority-encryption",
            "zones",
        ] {
            let response = control_request(control, "GET", &format!("/v1/{path}"), "");
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("HTTP/1.1 200 OK"), "{path}: {response}");
            let parsed = onetdns_core::json::parse(body);
            assert!(parsed.is_ok(), "{path}: {parsed:?} {body}");
        }
        generation.stop().unwrap();
    }
}

#[test]
fn the_management_api_answers_over_http_and_https_together() {
    let (control, https) = (free_addr(), free_addr());
    let mut cfg = Config::default();
    cfg.control_listen = Some(control);
    cfg.control_listen_https = Some(https);
    cfg.control_public_origins = vec![HttpsOrigin::parse("https://admin.example.com").unwrap()];
    cfg.tls_self_signed_host = Some("admin.example.com".to_string());
    cfg.listen = vec![free_addr()];
    cfg.workers = 1;
    let generation = Running::serving(cfg, None, None, ServeShared::default());

    let response = control_request(control, "GET", "/v1/auth", "");
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    let request = "GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n";
    let (mut conn, mut tcp, _) = https_client(https, b"http/1.1").into_parts();
    conn.write_app(&mut tcp, request.as_bytes()).unwrap();
    let response = String::from_utf8(conn.read_app(&mut tcp).unwrap()).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(
        response.ends_with('}'),
        "레코드 하나에 다 담지 않음: {response}"
    );

    let local = format!("GET /v1/auth HTTP/1.1\r\nHost: {https}\r\n\r\n");
    let response = https_answer(https, &local);
    assert!(response.starts_with("HTTP/1.1 421 "), "{response}");

    let failures = || error_count("control", "tls_handshake");
    let before = failures();
    let mut plain = TcpStream::connect(https).unwrap();
    plain.write_all(request.as_bytes()).unwrap();
    let mut response = Vec::new();
    let _ = plain.read_to_end(&mut response);
    assert!(!response.starts_with(b"HTTP"), "TLS 없이 답했습니다");
    assert!(failures() > before);

    generation.stop().unwrap();
}
