use super::*;
use std::sync::Arc;

use onetdns_core::memory::Budget;

use crate::api::admission::field_bytes;
use crate::api::auth::{Auth, Role, UserCred};
use crate::api::route::status_code;
use crate::api::testing::{
    control_error_count, exchange, hash_eventually, login_eventually, raw_control_request,
    test_state, TEST_REQUEST_BYTES,
};
use crate::api::Controls;

fn ok(body: Vec<u8>) -> Response {
    Response::new("200 OK", "text/plain", Body::Owned(body))
}

#[test]
fn a_response_goes_out_in_pieces_and_whole() {
    let mut head = Vec::new();
    ok(Vec::new()).write_head(&mut head);
    let fits = MAX_DNS_WIRE_LEN - (head.len() + 4);
    for len in [0, 1, fits, fits + 1, 3 * MAX_DNS_WIRE_LEN + 7] {
        let body: Vec<u8> = (0..len).map(|at| at as u8).collect();
        let mut response = ok(body.clone());
        let mut sent = Vec::new();
        let mut pieces = 0;
        loop {
            let mut piece = Vec::new();
            let more = response.write(&mut piece);
            assert!(!piece.is_empty() && piece.len() <= MAX_DNS_WIRE_LEN);
            sent.extend_from_slice(&piece);
            pieces += 1;
            if !more {
                break;
            }
        }
        assert_eq!(pieces, sent.len().div_ceil(MAX_DNS_WIRE_LEN));
        let length = format!("\r\ncontent-length: {len}\r\nconnection: close\r\n\r\n");
        let (head, rest) = sent.split_at(sent.len() - len);
        let head = std::str::from_utf8(head).unwrap();
        assert!(
            head.starts_with("HTTP/1.1 200 OK\r\n") && head.ends_with(&length),
            "{head}"
        );
        assert!(rest == body, "조각을 이으면 본문과 다릅니다");
    }
}

#[test]
fn every_overload_answer_says_when_to_ask_again() {
    let retry = |status| {
        let (_, fields, _) = Response::text(status, "").into_parts();
        let retry = fields.into_iter().find(|(name, _)| name == "retry-after");
        retry.map(|(_, value)| value)
    };
    assert_eq!(retry("503 Service Unavailable").as_deref(), Some("1"));
    assert_eq!(retry("500 Internal Server Error"), None);
}

#[test]
fn text_responses_declare_utf8() {
    let declared = |ctype| {
        let response = Response::new("200 OK", ctype, Body::Fixed(&[]));
        let (code, mut fields, _) = response.into_parts();
        assert_eq!((code, fields[0].0.as_ref()), ("200", "content-type"));
        fields.swap_remove(0).1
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
    let response = raw_control_request(
        b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nCookie: theme=dark\r\n\
          Cookie: onetdns_session=stale\r\nConnection: close\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
}

#[test]
fn every_answer_tells_the_browser_what_to_refuse() {
    let refused = raw_control_request(
        b"GET /v1/stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let taken = raw_control_request(
        b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");
    assert!(taken.starts_with("HTTP/1.1 200"), "{taken}");
    for response in [refused, taken] {
        let (head, _) = response.split_once("\r\n\r\n").unwrap();
        for field in [
            "cache-control: no-store",
            "x-content-type-options: nosniff",
            "referrer-policy: no-referrer",
            "permissions-policy: camera=(), microphone=(), geolocation=()",
            "x-frame-options: DENY",
            "content-security-policy: default-src 'self'; script-src 'self' 'unsafe-eval'; \
             style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; \
             object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ] {
            assert!(head.lines().any(|line| line == field), "{field}: {head}");
        }
    }
}

#[test]
fn pre_auth_rejections_are_recorded() {
    let before_host = control_error_count("host_not_loopback");
    let before_origin = control_error_count("cross_origin");
    let before_body = control_error_count("body_too_large");
    let before_type = control_error_count("content_type");

    let _ = raw_control_request(b"GET /v1/auth HTTP/1.1\r\nHost: evil.example\r\n\r\n");
    let _ = raw_control_request(
        b"GET /v1/auth HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\n\r\n",
    );
    let oversized = format!(
        "POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\
         Content-Length: {TEST_REQUEST_BYTES}\r\n\r\n"
    );
    let _ = raw_control_request(oversized.as_bytes());
    let _ = raw_control_request(
        b"POST /v1/config/validate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer adm\r\n\
          Content-Length: 2\r\n\r\n{}",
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
    // Clocks move in coarse ticks on Windows, so a request may share the sign-in's.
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

fn read(path: &str, media: &str, text: &str, st: &AppState) -> Result<(String, Share), Halt> {
    let head = Head {
        method: "POST".into(),
        target: path.into(),
        content_type: Some(media.into()),
        ..Head::default()
    };
    let mut body = Buffer::new(Share::new(st.requests.clone()));
    assert!(body.extend(text.as_bytes(), text.len()));
    read_body(&head, body, None, st)
}

fn state_with(bytes: usize) -> AppState {
    AppState {
        requests: Arc::new(Budget::new(bytes)),
        ..test_state("adm", "ro")
    }
}

#[test]
fn a_json_body_pays_for_its_parse() {
    let body = r#"{"username":"alice","password":"s3cret-passphrase"}"#;
    let needed = body.len() + json::memory_bound(body);
    let take = |st: &AppState| read("/v1/login", "application/json", body, st);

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
    assert!(other.resize(0, needed - body.len()));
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
        let Ok((_, share)) = read(path, media, body, &st) else {
            panic!("{path}: 요청 메모리에 맞는 본문을 거절했습니다");
        };
        let parsed = if pays { parse(body) } else { 0 };
        assert_eq!(
            share.held(),
            body.len() + parsed,
            "{path}: 본문의 몫이 파싱에 치를 메모리와 맞지 않습니다"
        );
    }
}

#[test]
fn a_response_is_paid_for_like_a_request() {
    let st = state_with(1000);
    let pay = |method, path, bytes| {
        let mut body = Body::Owned(vec![0; bytes]);
        let paid = pay_for(&mut body, method, path, None, &st);
        assert_eq!(body.len(), bytes);
        paid.map(|()| body)
    };
    let body = pay("GET", "/v1/backup", 1000).ok();
    assert!(matches!(body, Some(Body::Paid(_))));
    assert_eq!(st.requests.used(), 1000);
    drop(body);

    let other = Share::new(st.requests.clone());
    assert!(other.resize(0, 1000));
    let before = control_error_count("request_budget");
    let waits = pay("POST", "/v1/config/diff", 600);
    assert!(matches!(waits, Err(Halt::Overloaded)));
    assert!(control_error_count("request_budget") > before);
    let fits_alone = pay("GET", "/v1/backup", 1000);
    assert!(matches!(fits_alone, Err(Halt::Overloaded)));
    let change = pay("POST", "/v1/config/apply", 600);
    assert!(matches!(change, Ok(Body::Owned(_))));
    drop(other);

    let before = control_error_count("response_too_large");
    let too_large = pay("GET", "/v1/backup", 1001);
    assert!(matches!(
        too_large,
        Err(Halt::Refused("500 Internal Server Error", _))
    ));
    assert!(control_error_count("response_too_large") > before);
    assert_eq!(st.requests.used(), 0, "응답이 메모리를 놓지 않았습니다");
}

#[test]
fn a_response_pays_for_the_memory_it_holds() {
    let budget = 32 * 1024;
    let st = AppState {
        requests: Arc::new(Budget::new(budget)),
        controls: Arc::new(Controls {
            export: Box::new(move |out| out.write_str(&"x".repeat(budget + 1))),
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
}

#[test]
fn a_request_lets_go_of_its_memory_before_its_response() {
    const REQUEST: &str = "POST /v1/policies/simulate HTTP/1.1\r\nHost: localhost\r\n\
         Authorization: Bearer adm\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    const LIMIT: usize = 64 * 1024;
    let room = LIMIT - field_bytes(REQUEST.len() - 2);
    let st = AppState {
        requests: Arc::new(Budget::new(LIMIT)),
        controls: Arc::new(Controls {
            policy_simulate: Box::new(move |_| "x".repeat(room)),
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
