use super::*;
use std::net::{TcpListener, TcpStream};

use onetdns_core::memory::Budget;
use onetdns_core::test_sockets::{deadline_accept, deadline_connect};

use crate::api::auth::{Role, UserCred};
use crate::api::route::status_code;
use crate::api::testing::{
    control_error_count, exchange, handle_conn, hash_eventually, login_eventually,
    raw_control_request, test_state, TEST_REQUEST_BYTES,
};
use crate::api::Controls;

#[test]
/// However many writes a response takes, a client reading slowly cannot hold it past the limit.
fn a_response_has_until_the_write_limit_to_go_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let stream = SharedTcp::new(server);
    let limit = Duration::from_secs(CONTROL_WRITE_TIMEOUT_SECS);
    let before = Instant::now();
    write_simple(stream.clone(), "200 OK", "text/plain", "", "x").unwrap();
    let deadline = stream.write_deadline().expect("응답에 쓰기 기한이 없음");
    assert!(
        deadline >= before + limit && deadline <= Instant::now() + limit,
        "응답 쓰기 기한이 상한과 다름"
    );
}

#[test]
/// Ambiguous body framing is what request smuggling exploits.
fn ambiguous_http_syntax_is_rejected() {
    for request in [
        b"GET\t/v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET /v1/auth HTTP/1.1\nHost: localhost\n\n".as_slice(),
        b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nX-Test\x01: ignored\r\n\r\n".as_slice(),
        b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nContent-Length: +0\r\n\r\n".as_slice(),
    ] {
        let response = raw_control_request(request);
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "ambiguous request was accepted: {response}"
        );
    }
}

#[test]
/// The audit log keeps the method, so one the API does not know would let anyone fill it.
fn an_unknown_method_is_not_implemented() {
    let response = raw_control_request(b"TRACE /v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        response.starts_with("HTTP/1.1 501 Not Implemented"),
        "{response}"
    );
}

#[test]
/// Only the memory for requests bounds a head.
fn a_head_is_read_until_it_outgrows_the_memory_for_requests() {
    let status = |request: &[u8]| {
        let response = raw_control_request(request);
        response.lines().next().unwrap_or_default().to_string()
    };
    let mut long = b"GET /v1/auth?".to_vec();
    long.resize(100_000, b'q');
    long.extend_from_slice(b" HTTP/1.1\r\nHost: localhost\r\n");
    for _ in 0..1000 {
        long.extend_from_slice(b"X-Fill: a\r\n");
    }
    long.extend_from_slice(b"\r\n");
    assert_eq!(
        status(&long),
        status(b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        "긴 헤드를 받지 않았습니다"
    );
    // Its fields are copied out, so a head that fits only alone is too large.
    let mut wide = b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nX-Fill: ".to_vec();
    wide.resize(TEST_REQUEST_BYTES * 2 / 5, b'a');
    wide.extend_from_slice(b"\r\n\r\n");
    assert!(status(&wide).starts_with("HTTP/1.1 431"));
    let mut endless = b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nX-Fill: ".to_vec();
    endless.resize(TEST_REQUEST_BYTES, b'a');
    assert!(status(&endless).starts_with("HTTP/1.1 431"));
}

#[test]
fn respond_async_is_read_as_one_preference_among_others() {
    for value in [
        "respond-async",
        "RESPOND-ASYNC",
        "wait=10, respond-async",
        "respond-async; foo=bar",
    ] {
        assert!(prefers_respond_async(value), "{value}");
    }
    for value in ["", "wait=10", "respond-asyncx", "x=respond-async"] {
        assert!(!prefers_respond_async(value), "{value}");
    }
}

#[test]
fn text_responses_declare_utf8() {
    let declared = |ctype| {
        let response = Response::new("200 OK", ctype, "", b"");
        let head = String::from_utf8(response.first).unwrap();
        let line = head.lines().find(|line| line.starts_with("Content-Type: "));
        line.unwrap()["Content-Type: ".len()..].to_string()
    };
    assert_eq!(declared("text/plain"), "text/plain; charset=utf-8");
    assert_eq!(
        declared("text/plain; version=0.0.4"),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert_eq!(
        declared("text/html; Charset=UTF-8"),
        "text/html; Charset=UTF-8",
        "이미 밝혔으면 덧붙이지 않습니다"
    );
    assert_eq!(
        declared("application/json"),
        "application/json",
        "JSON은 규격상 UTF-8이라 붙이지 않습니다"
    );
}

#[test]
fn repeated_cookie_header_fields_are_accepted_by_http_parser() {
    let st = test_state("adm", "ro");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("test listener address");

    std::thread::scope(|scope| {
        let server = scope.spawn(|| {
            handle_conn(deadline_accept(&listener), &st).expect("handle test request");
        });

        let mut client = deadline_connect(addr);
        let request = concat!(
            "GET /v1/auth HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Cookie: theme=dark\r\n",
            "Cookie: onetdns_session=stale\r\n",
            "Connection: close\r\n",
            "\r\n"
        );
        std::io::Write::write_all(&mut client, request.as_bytes()).expect("write test request");
        let mut response = String::new();
        std::io::Read::read_to_string(&mut client, &mut response).expect("read test response");
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.contains("X-Content-Type-Options: nosniff"),
            "{response}"
        );
        assert!(response.contains("Content-Security-Policy:"), "{response}");
        assert!(response.contains("Cache-Control: no-store"), "{response}");

        server.join().expect("join test server");
    });
}

#[test]
/// These rejections happen before the audit path; uncounted, attacks would show in neither the
/// log nor the dashboard.
fn pre_auth_rejections_are_recorded() {
    let before_host = control_error_count("host_not_loopback");
    let before_origin = control_error_count("cross_origin");
    let before_body = control_error_count("body_too_large");
    let before_type = control_error_count("content_type");

    let _ = raw_control_request(b"GET /v1/auth HTTP/1.1\r\nHost: evil.example\r\n\r\n");
    let _ = raw_control_request(
        b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\n\r\n",
    );
    // The head counts too, so a body as long as all the memory for requests is too large.
    let oversized = format!(
        "POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\n\
         Content-Length: {TEST_REQUEST_BYTES}\r\n\r\n"
    );
    let _ = raw_control_request(oversized.as_bytes());
    let _ = raw_control_request(
        b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
    );

    assert!(
        control_error_count("host_not_loopback") > before_host,
        "리바인딩 거절이 기록되지 않았습니다"
    );
    assert!(
        control_error_count("cross_origin") > before_origin,
        "교차 출처 거절이 기록되지 않았습니다"
    );
    assert!(
        control_error_count("body_too_large") > before_body,
        "본문 크기 초과 거절이 기록되지 않았습니다"
    );
    assert!(
        control_error_count("content_type") > before_type,
        "Content-Type 거절이 기록되지 않았습니다"
    );
}

#[test]
fn repeated_cookie_headers_are_combined() {
    let mut cookie = String::new();
    append_cookie_header(&mut cookie, "theme=dark");
    append_cookie_header(&mut cookie, "onetdns_session=token-a; lang=ko");

    assert_eq!(cookie, "theme=dark; onetdns_session=token-a; lang=ko");
    assert!(session_cookies(&cookie, "onetdns_session").eq(["token-a"]));
}

#[test]
fn every_session_cookie_of_a_name_is_seen() {
    let cookie = "onetdns_session=stale; onetdns_session=active; onetdns_session=active";
    assert!(session_cookies(cookie, "onetdns_session").eq(["stale", "active", "active"]));
}

#[test]
fn valid_session_cookie_is_preferred_over_stale_duplicate() {
    let auth = Auth::new(vec![], vec![]).with_users(vec![UserCred {
        name: "alice".to_string(),
        hash: hash_eventually("s3cret-passphrase").into(),
        role: Role::Admin,
    }]);
    let Ok((active, _, _)) = login_eventually(&auth, "alice", "s3cret-passphrase") else {
        panic!("login");
    };
    let candidates = ["stale", active.as_str()];
    assert_eq!(select_session_cookie(candidates.into_iter(), &auth), active);
}

#[test]
fn a_wrong_bearer_is_not_replaced_by_the_session_cookie() {
    let mut st = test_state("adm", "ro");
    st.auth = Arc::new(Auth::new(vec![], vec![]).with_users(vec![UserCred {
        name: "alice".into(),
        hash: hash_eventually("s3cret-passphrase").into(),
        role: Role::Admin,
    }]));
    let Ok((session, _, _)) = login_eventually(st.auth.as_ref(), "alice", "s3cret-passphrase")
    else {
        panic!("login ok");
    };
    assert_eq!(
        st.auth.resolve("garbage", &session),
        None,
        "틀린 베어러 뒤에서 세션으로 인증됨"
    );
    assert_eq!(st.auth.resolve("", &session), Some(Role::Admin));
    let with_wrong_bearer = route(
        "POST",
        "/v1/cache/flush",
        "Bearer garbage",
        &session,
        "",
        &Caller::direct(None),
        &st,
    );
    assert_eq!(status_code(with_wrong_bearer.status), 401);

    let request = format!(
        "POST /v1/cache/flush HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer garbage\r\n\
         Cookie: onetdns_session={session}\r\nContent-Length: 0\r\n\r\n"
    );
    let response = exchange(&st, &request);
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
}

#[test]
fn signing_out_ends_every_session_cookie() {
    let mut st = test_state("adm", "ro");
    st.auth = Arc::new(Auth::new(vec![], vec![]).with_users(vec![UserCred {
        name: "alice".into(),
        hash: hash_eventually("s3cret-passphrase").into(),
        role: Role::Admin,
    }]));
    let sessions: Vec<String> = (0..2)
        .map(
            |_| match login_eventually(st.auth.as_ref(), "alice", "s3cret-passphrase") {
                Ok((session, _, _)) => session,
                Err(_) => panic!("login ok"),
            },
        )
        .collect();
    let request = format!(
        "POST /v1/logout HTTP/1.1\r\nHost: localhost\r\nX-OnetDNS-CSRF: 1\r\nCookie: \
         onetdns_session=stale; onetdns_session={}; onetdns_session={}\r\nContent-Length: 0\r\n\r\n",
        sessions[0], sessions[1]
    );
    let response = exchange(&st, &request);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    for session in &sessions {
        assert_eq!(
            st.auth.role_for_session(session),
            None,
            "로그아웃 뒤에 세션이 남았습니다"
        );
    }
}

#[test]
/// A screen left open keeps polling; were that activity, it would stay signed in for a day.
fn only_requests_a_person_makes_restart_the_idle_time() {
    let mut st = test_state("adm", "ro");
    st.auth = Arc::new(Auth::new(vec![], vec![]).with_users(vec![UserCred {
        name: "alice".into(),
        hash: hash_eventually("s3cret-passphrase").into(),
        role: Role::Admin,
    }]));
    let Ok((session, _, _)) = login_eventually(st.auth.as_ref(), "alice", "s3cret-passphrase")
    else {
        panic!("login ok");
    };
    let get = |path: &str, extra: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Cookie: onetdns_session={session}\r\n\r\n"
        )
    };
    let signed_in = st.auth.idle_expiry_ms(&session).unwrap();
    // Sessions are timed by a clock that moves in coarse ticks on Windows; a request within the
    // tick of the sign-in could not move the idle time.
    let millis = || onetdns_core::uptime().as_millis();
    let read_at = millis();
    while millis() == read_at {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }

    let polled = exchange(&st, &get("/v1/stats", "X-OnetDNS-Background: 1\r\n"));
    assert!(polled.starts_with("HTTP/1.1 200"), "{polled}");
    let _ = exchange(&st, &get("/v1/dashboard/ws", ""));
    assert_eq!(
        st.auth.idle_expiry_ms(&session),
        Some(signed_in),
        "자동 요청과 스트림은 비활성 시간을 늘리지 않아야 합니다"
    );

    let _ = exchange(&st, &get("/v1/stats", ""));
    assert!(
        st.auth.idle_expiry_ms(&session).unwrap() > signed_in,
        "사람이 보낸 요청은 비활성 시간을 다시 시작해야 합니다"
    );
}

/// Gives a byte a read, as a peer sending slowly does.
struct Trickle<'a>(&'a [u8]);

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some((&first, rest)) = self.0.split_first() else {
            return Ok(0);
        };
        buf[0] = first;
        self.0 = rest;
        Ok(1)
    }
}

#[test]
/// A request is read until its head and Content-Length say it is whole, and no further. One the
/// memory for requests cannot hold beside the others is turned away, and that is recorded.
fn a_request_is_read_whole_into_memory_its_share_pays_for() {
    let request = b"POST /v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n{}{}";
    let budget = Arc::new(Budget::new(1 << 20));
    let mut received = Buffer::new(Share::new(budget.clone()));
    let sent = [request.as_slice(), b"next"].concat();
    assert!(read_request(&mut Trickle(&sent), &mut received, budget.limit(), None).is_ok());
    assert_eq!(&*received, request);
    drop(received);

    let other = Share::new(budget.clone());
    assert!(other.resize(0, budget.limit()));
    let mut large = format!(
        "POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
        budget.limit() / 2
    )
    .into_bytes();
    large.resize(large.len() + budget.limit() / 2, b'x');
    let mut received = Buffer::new(Share::new(budget.clone()));
    let before = control_error_count("request_budget");
    assert!(matches!(
        read_request(&mut large.as_slice(), &mut received, budget.limit(), None),
        Err(Halt::Overloaded)
    ));
    assert!(control_error_count("request_budget") > before);
    assert!(received.share().held() <= budget.limit() / 2);
}

/// `request` in a buffer just its length, paid for by a share of `budget`.
fn paid(budget: &Arc<Budget>, request: &[u8]) -> Buffer {
    let mut received = Buffer::new(Share::new(budget.clone()));
    assert!(received.extend(request, request.len()));
    received
}

/// The test server's state with `bytes` of memory for requests.
fn state_with(bytes: usize) -> AppState {
    AppState {
        requests: Arc::new(Budget::new(bytes)),
        ..test_state("adm", "ro")
    }
}

#[test]
/// The dashboard stream has no body and stays open for hours, so it keeps only its head.
fn a_request_without_a_body_keeps_only_its_head() {
    let st = test_state("adm", "ro");
    let request = b"GET /v1/dashboard/ws HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let received = paid(&st.requests, request);
    let Ok((head, head_len)) = read_head(&received, st.requests.limit(), None) else {
        panic!("헤드를 읽지 못했습니다");
    };
    let Ok((body, share)) = take_body(&head, received, head_len, 0, None, &st) else {
        panic!("본문 없는 요청을 거절했습니다");
    };
    assert!(body.is_empty());
    assert_eq!(share.held(), head_fields(request.len()));
    assert_eq!(
        st.requests.used(),
        share.held(),
        "받은 바이트를 놓지 않았습니다"
    );
}

#[test]
/// A JSON body's share also pays for the most its parse can hold. A body the memory for
/// requests cannot hold even alone is too large; one it cannot hold beside the others waits.
fn a_json_body_pays_for_its_parse() {
    let body = r#"{"username":"alice","password":"s3cret-passphrase"}"#;
    let request = format!(
        "POST /v1/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let head_len = request.len() - body.len();
    let needed = request.len() + json::memory_bound(body);
    let head = Head {
        method: "POST".into(),
        target: "/v1/login".into(),
        content_type: Some("application/json".into()),
        ..Head::default()
    };
    let take = |st: &AppState| {
        let received = paid(&st.requests, request.as_bytes());
        take_body(&head, received, head_len, body.len(), None, st)
    };

    let st = state_with(needed);
    let Ok((text, share)) = take(&st) else {
        panic!("요청 메모리에 맞는 본문을 거절했습니다");
    };
    assert_eq!(text, body);
    assert_eq!(share.held(), needed);
    drop(share);

    let small = state_with(needed - 1);
    assert!(matches!(
        take(&small),
        Err(Halt::Refused("413 Payload Too Large", _))
    ));
    assert_eq!(small.requests.used(), 0);

    let other = Share::new(st.requests.clone());
    assert!(other.resize(0, request.len()));
    let before = control_error_count("request_budget");
    assert!(matches!(take(&st), Err(Halt::Overloaded)));
    assert!(control_error_count("request_budget") > before);
    drop(other);
    assert_eq!(
        st.requests.used(),
        0,
        "거절한 요청의 메모리를 놓지 않았습니다"
    );
}

#[test]
/// A config fragment's share also pays for the most its parse can hold, whichever of its types
/// it comes as. A zone's text pays only for itself: what its parse builds is the zone, which
/// the zone budget counts.
fn a_config_fragment_pays_for_its_parse() {
    let body = "cache_size = 4096\n";
    let parse: fn(&str) -> usize = |text| 7 * text.len();
    let st = AppState {
        controls: Arc::new(Controls {
            config_parse_memory: parse,
            ..Controls::noop()
        }),
        ..test_state("adm", "ro")
    };
    for (path, media, pays) in [
        ("/v1/config/validate", "text/plain", true),
        ("/v1/config/diff", "application/toml", true),
        ("/v1/config/apply", "text/plain; charset=utf-8", true),
        ("/v1/zones/example.test", "text/plain", false),
    ] {
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {media}\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let head = Head {
            method: "POST".into(),
            target: path.into(),
            content_type: Some(media.into()),
            ..Head::default()
        };
        let received = paid(&st.requests, request.as_bytes());
        let head_len = request.len() - body.len();
        let Ok((_, share)) = take_body(&head, received, head_len, body.len(), None, &st) else {
            panic!("{path}: 요청 메모리에 맞는 본문을 거절했습니다");
        };
        let parsed = if pays { parse(body) } else { 0 };
        assert_eq!(
            share.held(),
            request.len() + parsed,
            "{path}: 본문의 몫이 파싱에 치를 메모리와 맞지 않습니다"
        );
    }
}

#[test]
/// Too big for now waits, too big ever is not sent, and a change's response goes out anyway.
fn a_response_is_paid_for_like_a_request() {
    let st = state_with(1000);
    let Ok(Some(paid)) = pay_for_response(&st, "GET", "/v1/backup", 1000, None) else {
        panic!("요청 메모리에 맞는 응답을 거절했습니다");
    };
    assert_eq!(paid.held(), 1000);
    drop(paid);

    let other = Share::new(st.requests.clone());
    assert!(other.resize(0, 1000));
    let before = control_error_count("request_budget");
    let waits = pay_for_response(&st, "POST", "/v1/config/diff", 600, None);
    assert!(matches!(waits, Err(Halt::Overloaded)));
    assert!(control_error_count("request_budget") > before);
    let fits_alone = pay_for_response(&st, "GET", "/v1/backup", 1000, None);
    assert!(matches!(fits_alone, Err(Halt::Overloaded)));
    let change = pay_for_response(&st, "POST", "/v1/config/apply", 600, None);
    assert!(matches!(change, Ok(None)));
    drop(other);

    let before = control_error_count("response_too_large");
    let too_large = pay_for_response(&st, "GET", "/v1/backup", 1001, None);
    assert!(matches!(
        too_large,
        Err(Halt::Refused("500 Internal Server Error", _))
    ));
    assert!(control_error_count("response_too_large") > before);
    assert_eq!(st.requests.used(), 0, "응답이 메모리를 놓지 않았습니다");
}

#[test]
/// A built-in page costs only its first record's buffer; a built body pays for itself too.
fn a_response_pays_for_the_memory_it_holds() {
    let budget = 2 * onetdns_tls::MAX_FRAGMENT;
    let st = AppState {
        requests: Arc::new(Budget::new(budget)),
        controls: Arc::new(Controls {
            export: Box::new(move || "x".repeat(budget)),
            ..Controls::noop()
        }),
        ..test_state("adm", "ro")
    };
    let page = exchange(&st, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(page.starts_with("HTTP/1.1 200 OK"), "{}", &page[..64]);
    assert!(page.len() > budget, "{}", page.len());

    let backup = exchange(
        &st,
        "GET /v1/backup HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\r\n",
    );
    assert!(backup.starts_with("HTTP/1.1 500 "), "{}", &backup[..64]);
    assert_eq!(st.requests.used(), 0, "응답이 메모리를 놓지 않았습니다");

    let response = Response::new("200 OK", "text/html", "", &[b'x'; 1 << 20]);
    assert_eq!(response.held(), onetdns_tls::MAX_FRAGMENT);
    for body in [&b""[..], b"ok", &[b'x'; 1000]] {
        let response = Response::new("200 OK", "text/plain", "ETag: \"x\"\r\n", body);
        assert_eq!(response.held(), response.first.len(), "{}", body.len());
    }
}

#[test]
fn a_request_lets_go_of_its_memory_before_its_response() {
    const REQUEST: &str = "POST /v1/policies/simulate HTTP/1.1\r\nHost: localhost\r\n\
         Authorization: Bearer adm\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    // Only the head's fields stay paid for while the response goes out.
    let room = 4 * onetdns_tls::MAX_FRAGMENT - head_fields(REQUEST.len() - 2);
    let st = AppState {
        requests: Arc::new(Budget::new(4 * onetdns_tls::MAX_FRAGMENT)),
        controls: Arc::new(Controls {
            policy_simulate: Box::new(move |_| "x".repeat(room - onetdns_tls::MAX_FRAGMENT)),
            ..Controls::noop()
        }),
        ..test_state("adm", "ro")
    };
    let response = exchange(&st, REQUEST);
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "{}",
        &response[..64]
    );
    assert_eq!(st.requests.used(), 0);
}
