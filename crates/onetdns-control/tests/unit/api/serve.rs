use super::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::mpsc;
use std::sync::Mutex;

use onetdns_core::memory::Share;
use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::test_sockets::deadline_connect;
use onetdns_core::{HttpsOrigin, MutexExt};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_runtime::stream::StreamListener;

use crate::api::caller::{control_caller, HostRejection, ProxyPolicy, Route};
use crate::api::http::SECURE_SESSION_COOKIE;
use crate::api::testing::{control_error_count, exchange, proxied_policy, serve, test_state};

const HEALTH: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";

fn response(client: &mut TcpStream) -> String {
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    response
}

#[test]
/// A thread answers a request, and a connection waits for one without: each of these is answered
/// in the order they complete, not the order they came.
fn requests_are_answered_as_they_complete() {
    let served = serve(&test_state("adm", "ro"));
    let (start, rest) = HEALTH.split_at(1);
    let mut clients: Vec<TcpStream> = (0..3)
        .map(|_| {
            let mut client = deadline_connect(served.listener.addr());
            client.write_all(start).unwrap();
            client
        })
        .collect();
    std::thread::sleep(Duration::from_millis(100));
    for order in [[0, 2].as_slice(), &[1]] {
        for &i in order {
            clients[i].write_all(rest).unwrap();
        }
        for &i in order {
            let response = response(&mut clients[i]);
            assert!(response.starts_with("HTTP/1.1 200"), "연결 {i}: {response}");
        }
    }
}

#[test]
/// The next handle on the socket cannot take a connection this listener already accepted, so
/// a request that arrives on it after the stop is still answered here.
fn a_request_after_the_stop_is_answered() {
    let mut served = serve(&test_state("adm", "ro"));
    let mut client = deadline_connect(served.listener.addr());
    std::thread::sleep(Duration::from_millis(100));
    served.listener.stop_reading();
    client.write_all(HEALTH).unwrap();
    let response = response(&mut client);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[test]
/// A reload that moves the management address runs on a connection of the listener it stops. Its
/// answer is written even when the apply outlasts the drain.
fn a_request_that_stops_its_listener_is_answered_however_long_it_works() {
    let mut st = test_state("adm", "ro");
    let listening = Arc::new(Mutex::new(None::<StreamListener>));
    let stopped = listening.clone();
    let (tell, stopped_reading) = mpsc::channel();
    Arc::get_mut(&mut st.controls).unwrap().config_reload = Box::new(move || {
        let mut listener = stopped.lock_recover().take().unwrap();
        listener.stop_reading();
        tell.send(()).unwrap();
        std::thread::sleep(DRAIN_LIMIT + Duration::from_secs(1));
        Ok("{\"accepted\":true}".to_string())
    });
    let served = serve(&st);
    let addr = served.listener.addr();
    *listening.lock_recover() = Some(served.listener);

    let mut client = deadline_connect(addr);
    client
        .write_all(
            b"POST /v1/config/reload HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\
              Content-Length: 0\r\n\r\n",
        )
        .unwrap();
    stopped_reading
        .recv_timeout(Duration::from_secs(5))
        .expect("자기 요청의 답을 기다리느라 리스너가 멈추지 않았습니다");
    let response = response(&mut client);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("{\"accepted\":true}"), "{response}");
}

#[test]
fn a_response_of_several_pieces_arrives_whole() {
    let mut st = test_state("adm", "ro");
    let backup = "x".repeat(3 * MAX_DNS_WIRE_LEN);
    let exported = backup.clone();
    Arc::get_mut(&mut st.controls).unwrap().export = Box::new(move || exported.clone());
    let request = "GET /v1/backup HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n";
    let response = exchange(&st, request);
    assert!(
        response.ends_with(&backup),
        "{}바이트만 왔습니다",
        response.len()
    );
}

#[test]
fn a_request_whose_handling_panics_is_answered() {
    let mut st = test_state("adm", "ro");
    Arc::get_mut(&mut st.controls).unwrap().export = Box::new(|| panic!("시험이 낸 패닉"));
    let request = "GET /v1/backup HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n";
    let failed = exchange(&st, request);
    assert!(failed.starts_with("HTTP/1.1 500 "), "{failed}");
    assert_eq!(st.requests.used(), 0);
}

/// A server for https://admin.example.com, shared with DoH.
fn shared() -> Arc<ControlServer> {
    let state = test_state("adm", "ro");
    state.proxy.store(Arc::new(ProxyPolicy {
        trusted: Vec::new(),
        origins: vec![HttpsOrigin::parse("https://admin.example.com").unwrap()],
        allow: vec!["127.0.0.0/8".parse().unwrap()],
    }));
    ControlServer::new(state)
}

#[test]
/// HTTP/2 requests get the HTTPS listener's checks: public origin and control_allow. Their
/// memory goes back once they are answered.
fn a_relayed_request_gets_the_https_listeners_answer() {
    let web = shared();
    let ask = |host: &str, peer: &str| {
        let request = format!("GET /v1/auth HTTP/1.1\r\nhost: {host}\r\n\r\n");
        let mut received = Buffer::new(Share::new(web.requests().clone()));
        assert!(received.extend(request.as_bytes(), request.len()));
        String::from_utf8(web.answer(received, peer.parse().unwrap(), 443)).unwrap()
    };
    let answered = ask("admin.example.com", "127.0.0.9:50000");
    assert!(answered.starts_with("HTTP/1.1 200 OK"), "{answered}");
    assert!(answered.contains("\"route\":\"https\""), "{answered}");
    let loopback = ask("127.0.0.1:443", "127.0.0.9:50000");
    assert!(loopback.starts_with("HTTP/1.1 421 "), "{loopback}");
    let outside = ask("admin.example.com", "203.0.113.5:50000");
    assert!(outside.starts_with("HTTP/1.1 403 "), "{outside}");
    assert_eq!(
        web.requests().used(),
        0,
        "답한 요청의 메모리를 놓지 않았습니다"
    );
}

#[test]
/// An HTTP/2 request DoH could not hold is answered and recorded as an HTTP/1.1 request turned
/// away for the same reason.
fn a_relayed_refusal_is_recorded_as_on_the_https_listener() {
    let web = shared();
    let peer: SocketAddr = "127.0.0.9:50000".parse().unwrap();
    let too_large = control_error_count("body_too_large");
    let overloaded = control_error_count("request_budget");

    let response = String::from_utf8(web.too_large(1 << 20, peer)).unwrap();
    assert!(response.starts_with("HTTP/1.1 413 "), "{response}");
    assert!(
        control_error_count("body_too_large") > too_large,
        "너무 큰 요청을 기록하지 않았습니다"
    );
    let response = String::from_utf8(web.overloaded(peer)).unwrap();
    assert!(response.starts_with("HTTP/1.1 503 "), "{response}");
    assert!(response.contains("Retry-After: 1\r\n"), "{response}");
    assert!(
        control_error_count("request_budget") > overloaded,
        "메모리가 모자라 거절한 요청을 기록하지 않았습니다"
    );
}

#[test]
/// The HTTPS listener answers only at a public origin, from any peer, and counts sign-in
/// failures per client network without reading X-Forwarded-For.
fn the_https_listener_answers_only_at_a_public_origin() {
    let policy = proxied_policy();
    let remote: SocketAddr = "203.0.113.9:50000".parse().unwrap();
    let host = "admin.example.com";
    let origin = Some("https://admin.example.com");

    let caller = control_caller(
        &policy,
        Some(remote),
        8554,
        host,
        origin,
        "198.51.100.7",
        true,
    )
    .expect("HTTPS 리스너가 공개 출처를 거절함");
    assert!(matches!(caller.route, Route::Https));
    assert_eq!(
        caller.login_source(),
        "203.0.113.9",
        "X-Forwarded-For를 읽음"
    );
    assert_eq!(caller.session_cookie(), SECURE_SESSION_COOKIE);
    assert!(caller.public(), "HTTPS 요청을 공개 경로로 보지 않음");

    assert_eq!(
        control_caller(
            &policy,
            Some(remote),
            8554,
            "127.0.0.1:8554",
            None,
            "",
            true
        )
        .err(),
        Some(HostRejection::Misdirected),
        "HTTPS 리스너가 루프백 Host를 받음"
    );
    assert_eq!(
        control_caller(&policy, Some(remote), 8554, "evil.example", None, "", true).err(),
        Some(HostRejection::Misdirected),
        "HTTPS 리스너가 공개 출처가 아닌 Host를 받음"
    );
    assert_eq!(
        control_caller(
            &policy,
            Some(remote),
            8554,
            host,
            Some("https://evil.example"),
            "",
            true
        )
        .err(),
        Some(HostRejection::CrossOrigin)
    );
    assert_eq!(
        control_caller(
            &ProxyPolicy::default(),
            Some(remote),
            8554,
            host,
            origin,
            "",
            true
        )
        .err(),
        Some(HostRejection::Misdirected),
        "공개 출처 설정 없이 HTTPS 요청을 받음"
    );

    let mapped: SocketAddr = "[::ffff:127.0.0.2]:50000".parse().unwrap();
    let local = control_caller(&policy, Some(mapped), 8554, host, origin, "", true).unwrap();
    assert_eq!(
        local.login_source(),
        "local",
        "루프백 주소를 바꿔 가며 로그인 실패 한도를 피할 수 있음"
    );
}
