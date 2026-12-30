use std::sync::atomic::Ordering;
use std::time::Duration;

use onetdns_core::test_sockets::{free_addr, woken};

use super::super::testing::Running;
use super::*;
use crate::testing::WAIT;

#[test]
fn retiring_a_dashboard_listener_wakes_it() {
    let jobs = JobGroup::default();
    let (waiting, started) = std::sync::mpsc::channel();
    let (report, stopped) = std::sync::mpsc::channel();
    open_control_listener(
        &jobs,
        &Arc::default(),
        ControlListener::Http,
        ([127, 0, 0, 1], 0).into(),
        1,
        move |_, stop, waker| {
            waiting.send(()).unwrap();
            let stopped = woken(waker, WAIT) && stop.load(Ordering::SeqCst);
            report.send(stopped).unwrap();
            Ok(std::thread::spawn(|| {}))
        },
    )
    .unwrap();
    started.recv().unwrap();
    jobs.retire_all();
    assert_eq!(stopped.recv(), Ok(true));
}

#[test]
/// Like every other listener, and as the listen address check assumes, `[::]` takes IPv4 too.
/// Windows opens IPv6 sockets IPv6-only unless told otherwise.
fn a_dashboard_on_the_unspecified_ipv6_address_accepts_ipv4() {
    if TcpListener::bind("[::1]:0").is_err() {
        return;
    }
    let jobs = JobGroup::default();
    let slot = Arc::new(Mutex::new(None));
    let any: SocketAddr = "[::]:0".parse().unwrap();
    open_control_listener(
        &jobs,
        &slot,
        ControlListener::Https,
        any,
        1,
        |listener, _, _| Ok(std::thread::spawn(move || drop(listener))),
    )
    .unwrap();
    let open = slot.lock_recover().as_ref().unwrap().local_addr().unwrap();
    assert!(
        std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, open.port())).is_ok(),
        "[::] 로 연 관리 API 가 IPv4 연결을 받지 않습니다"
    );
    jobs.retire_all();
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
/// A handoff retires the control group before the successor serves the management socket; by
/// then this process must no longer accept on it.
fn the_management_api_stops_accepting_before_its_group_retires() {
    let control = free_addr();
    let mut cfg = Config::default();
    cfg.control_listen = Some(control);
    cfg.listen = vec![free_addr()];
    cfg.workers = 1;
    let shared = ServeShared::default();
    let generation = Running::serving(cfg, None, None, shared.clone());

    // From here on only the listener's own handle keeps the socket open.
    drop(shared.control_listener.lock_recover().take());
    shared.control_jobs.retire_all();
    assert!(
        std::net::TcpStream::connect_timeout(&control, Duration::from_secs(3)).is_err(),
        "the management API still listened after its group retired"
    );

    generation.stop().unwrap();
}

fn https_client(addr: SocketAddr, alpn: &[u8]) -> onetdns_tls::TlsStream<std::net::TcpStream> {
    let mut tcp = std::net::TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let config = onetdns_tls::ClientConfig {
        server_name: "admin.example.com".to_string(),
        roots: None,
        insecure_verifier: Some(
            onetdns_tls::InsecureVerifier::dangerously_disable_certificate_verification(),
        ),
        alpn: vec![alpn.to_vec()],
        ..Default::default()
    };
    let conn = onetdns_tls::client_handshake(&mut tcp, config).expect("TLS 핸드셰이크");
    onetdns_tls::TlsStream::new(conn, tcp)
}

#[test]
fn a_doh_address_shared_with_the_dashboard_serves_both() {
    use onetdns_http2::frame::{self, flags, frame_type, FrameHeader};
    use std::io::{Read as _, Write as _};

    let (shared, elsewhere) = (free_addr(), free_addr());
    let origin = "https://admin.example.com";
    let cfg = Config {
        control_listen_https: Some(shared),
        control_public_origins: vec![onetdns_core::HttpsOrigin::parse(origin).unwrap()],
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

    // The body's record moves with the connection, still sealed.
    let (mut conn, mut tcp, _) = https_client(shared, b"http/1.1").into_parts();
    let mut records = Vec::new();
    let login = "POST /v1/auth/login HTTP/1.1\r\nHost: admin.example.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n";
    for part in [login, "{}"] {
        conn.seal(part.as_bytes(), &mut records).unwrap();
    }
    tcp.write_all(&records).unwrap();
    let mut tls = onetdns_tls::TlsStream::new(conn, tcp);
    let mut response = String::new();
    tls.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 4"), "{response}");

    let mut tls = https_client(elsewhere, b"http/1.1");
    tls.write_all(auth.as_bytes()).unwrap();
    let mut response = String::new();
    tls.read_to_string(&mut response).unwrap();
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

#[test]
/// Both management listeners serve one generation; the HTTPS one with the encrypted DNS
/// certificate, at the public origin only.
fn the_management_api_answers_over_http_and_https_together() {
    use std::io::{Read as _, Write as _};

    let (control, https) = (free_addr(), free_addr());
    let mut cfg = Config::default();
    cfg.control_listen = Some(control);
    cfg.control_listen_https = Some(https);
    cfg.control_public_origins =
        vec![onetdns_core::HttpsOrigin::parse("https://admin.example.com").unwrap()];
    cfg.tls_self_signed_host = Some("admin.example.com".to_string());
    cfg.listen = vec![free_addr()];
    cfg.workers = 1;
    let generation = Running::serving(cfg, None, None, ServeShared::default());

    let mut plain = std::net::TcpStream::connect(control).unwrap();
    plain
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(plain, "GET /v1/auth HTTP/1.1\r\nHost: {control}\r\n\r\n").unwrap();
    let mut response = String::new();
    plain.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    let mut tls = https_client(https, b"http/1.1");
    tls.write_all(b"GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    tls.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

    generation.stop().unwrap();
}
