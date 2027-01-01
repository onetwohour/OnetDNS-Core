use super::*;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

use onetdns_core::tcp::DRAIN_LIMIT;
use onetdns_core::test_sockets::deadline_connect;
use onetdns_core::test_time::WAIT;
use onetdns_core::{HttpsOrigin, MutexExt};
use onetdns_proto::wire::MAX_DNS_WIRE_LEN;
use onetdns_runtime::stream::StreamListener;

use crate::api::caller::{
    control_caller, HostRejection, ProxyPolicy, Route, SECURE_SESSION_COOKIE,
};
use crate::api::testing::{
    control_error_count, exchange, proxied_policy, serve, state_over, test_state, Sample,
    TEST_REQUEST_BYTES,
};

const HEALTH: &[u8] = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";

fn response(client: &mut TcpStream) -> String {
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    response
}

#[test]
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
fn a_request_that_stops_its_listener_is_answered_however_long_it_works() {
    let listening = Arc::new(Mutex::new(None::<StreamListener>));
    let stopped = listening.clone();
    let (tell, stopped_reading) = mpsc::channel();
    let st = state_over(Sample {
        reload: Box::new(move || {
            let mut listener = stopped.lock_recover().take().unwrap();
            listener.stop_reading();
            tell.send(()).unwrap();
            std::thread::sleep(DRAIN_LIMIT + Duration::from_secs(1));
            Ok("{\"accepted\":true}".to_string())
        }),
        ..Sample::default()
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
        .recv_timeout(WAIT)
        .expect("자기 요청의 답을 기다리느라 리스너가 멈추지 않았습니다");
    let response = response(&mut client);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("{\"accepted\":true}"), "{response}");
}

#[test]
fn a_response_of_several_pieces_arrives_whole() {
    let rule = "x".repeat(3 * MAX_DNS_WIRE_LEN);
    let backup = format!("{{\"block\":[\"{rule}\"],\"allow\":[]}}");
    let st = state_over(Sample {
        lists: Mutex::new((vec![rule], Vec::new())),
        ..Sample::default()
    });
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
    let st = state_over(Sample {
        zones_list: Box::new(|_| panic!("시험이 낸 패닉")),
        ..Sample::default()
    });
    let request = "GET /v1/zones HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n";
    let failed = exchange(&st, request);
    assert!(failed.starts_with("HTTP/1.1 500 "), "{failed}");
    assert_eq!(st.requests.used(), 0);
}

fn shared() -> Arc<ControlServer> {
    let state = test_state("adm", "ro");
    state.proxy.store(Arc::new(ProxyPolicy {
        trusted: Vec::new(),
        origins: vec![HttpsOrigin::parse("https://admin.example.com").unwrap()],
        allow: vec!["127.0.0.0/8".parse().unwrap()],
    }));
    ControlServer::new(state)
}

fn relayed(
    web: &Arc<ControlServer>,
    connections: &Arc<Budget>,
    [host, path, length]: [&str; 3],
    peer: &str,
) -> (&'static str, String) {
    let lines = [
        (":method", "GET"),
        (":authority", host),
        (":path", path),
        ("content-length", length),
    ];
    let lines = lines
        .iter()
        .map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    let response = match web.admit(lines, connections, peer.parse().unwrap(), 443) {
        Ok(request) => request.answer().unwrap(),
        Err(response) => response,
    };
    let (code, _, body) = response.into_parts();
    (code, String::from_utf8(body.to_vec()).unwrap())
}

#[test]
fn a_relayed_request_gets_the_https_listeners_answer() {
    let (web, connections) = (shared(), Arc::new(Budget::new(TEST_REQUEST_BYTES)));
    let ask = |host, peer| relayed(&web, &connections, [host, "/v1/auth", "0"], peer);
    let (code, answered) = ask("admin.example.com", "127.0.0.9:50000");
    assert_eq!(code, "200", "{answered}");
    assert!(answered.contains("\"route\":\"https\""), "{answered}");
    assert_eq!(ask("127.0.0.1:443", "127.0.0.9:50000").0, "421");
    assert_eq!(ask("admin.example.com", "203.0.113.5:50000").0, "403");
    assert_eq!(
        connections.used(),
        0,
        "답한 요청의 메모리를 놓지 않았습니다"
    );
}

#[test]
fn a_relayed_refusal_is_recorded_as_on_the_https_listener() {
    let (web, connections) = (shared(), Arc::new(Budget::new(TEST_REQUEST_BYTES)));
    let ask = |length: &str| {
        let line = ["admin.example.com", "/v1/auth", length];
        relayed(&web, &connections, line, "127.0.0.9:50000").0
    };
    let too_large = control_error_count("body_too_large");
    assert_eq!(ask(&TEST_REQUEST_BYTES.to_string()), "413");
    assert!(
        control_error_count("body_too_large") > too_large,
        "너무 큰 요청을 기록하지 않았습니다"
    );
    let overloaded = control_error_count("request_budget");
    let others = [(); 2].map(|()| Share::new(connections.clone()));
    others[0].charge(0, TEST_REQUEST_BYTES);
    others[1].charge(0, 1);
    assert_eq!(ask("0"), "503");
    assert!(
        control_error_count("request_budget") > overloaded,
        "메모리가 모자라 거절한 요청을 기록하지 않았습니다"
    );
}

#[test]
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
    assert_eq!(caller.cookie_name(), SECURE_SESSION_COOKIE);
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
