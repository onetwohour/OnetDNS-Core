use super::*;

use crate::api::auth::{Role, UserCred};
use crate::api::http::{answer, Outcome};
use crate::api::public::{clear_acme_http01, set_acme_http01};
use crate::api::testing::{
    control_error_count, hash_eventually, login_eventually, test_state, written, TEST_REQUEST_BYTES,
};

const SIGN_IN: &str = "Authorization: Bearer adm\r\n";

fn conn() -> ConnInfo {
    ConnInfo {
        peer: "127.0.0.9:50000".parse().unwrap(),
        local_port: 8553,
        https: false,
    }
}

fn arriving(connections: &Arc<Budget>) -> Arriving {
    Arriving::new(Share::new(connections.clone()))
}

fn connections() -> Arc<Budget> {
    Arc::new(Budget::new(TEST_REQUEST_BYTES))
}

fn post(path: &str, more: &str, length: usize) -> String {
    format!("POST {path} HTTP/1.1\r\nHost: localhost\r\n{more}Content-Length: {length}\r\n\r\n")
}

fn admit(request: &str, connections: &Arc<Budget>, st: &AppState) -> Result<Incoming, Halt> {
    let mut arriving = arriving(connections);
    let head_len = arriving.take(request.as_bytes(), conn().peer)?;
    arriving.admit(head_len.expect("끝난 머리"), conn(), st)
}

fn status(result: Result<Incoming, Halt>) -> &'static str {
    match result {
        Ok(_) => "admitted",
        Err(halt) => halt.response().into_parts().0,
    }
}

fn over_http2(lines: &[(&str, &str)], st: &AppState) -> Result<Incoming, Halt> {
    let lines = lines
        .iter()
        .map(|(name, value)| (name.as_bytes(), value.as_bytes()));
    Incoming::of_http2(lines, Share::new(connections()), conn(), st)
}

#[test]
fn a_head_is_whole_at_its_empty_line_however_it_comes() {
    let head = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    for piece in 1..=head.len() {
        let budget = connections();
        let mut arriving = arriving(&budget);
        assert!(!arriving.begun());
        let mut pieces = head.chunks(piece).peekable();
        while let Some(bytes) = pieces.next() {
            let whole = arriving.take(bytes, conn().peer).ok().unwrap();
            let expected = pieces.peek().is_none().then_some(head.len());
            assert_eq!(whole, expected, "{piece}바이트씩");
            assert!(arriving.begun());
            assert_eq!(arriving.paid(), budget.used());
        }
    }
}

#[test]
fn a_head_the_connections_cannot_pay_for_is_refused() {
    let st = test_state("adm", "ro");
    let budget = Arc::new(Budget::new(256));
    let other = Share::new(budget.clone());
    assert!(other.resize(0, 256));
    let before = control_error_count("request_budget");
    let refused = arriving(&budget).take(&[b'G'; 256], conn().peer);
    assert!(matches!(refused, Err(Halt::Overloaded)));
    assert!(control_error_count("request_budget") > before);
    drop(other);

    let before = control_error_count("head_too_large");
    let long = arriving(&budget).take(&[b'G'; 257], conn().peer).err();
    assert_eq!(long.map(|halt| halt.response().into_parts().0), Some("431"));
    let fields = format!("GET / HTTP/1.1\r\nHost: localhost\r\nX: {:100}\r\n\r\n", "");
    assert_eq!(status(admit(&fields, &budget, &st)), "431");
    assert!(control_error_count("head_too_large") >= before + 2);
    assert_eq!(budget.used(), 0);
}

#[test]
fn only_who_is_signed_in_takes_the_memory_for_requests() {
    let st = test_state("adm", "ro");
    let budget = connections();
    let head = |more| post("/v1/config/apply", more, 4) + "{}{}";

    let known = admit(&head(SIGN_IN), &budget, &st).ok().unwrap();
    assert!(known.signed_in);
    assert_eq!((known.paid(), budget.used()), (0, 0));
    assert_eq!(st.requests.used(), known.body.share().held());
    assert!(st.requests.used() >= known.fields + known.body.len());
    assert_eq!(&*known.body, b"{}{}");
    drop(known);
    assert_eq!(st.requests.used(), 0);

    let unknown = admit(&head(""), &budget, &st).ok().unwrap();
    assert!(!unknown.signed_in);
    assert_eq!(st.requests.used(), 0);
    assert_eq!(
        (unknown.paid(), budget.used()),
        (unknown.fields, unknown.fields)
    );
    assert!(unknown.body.is_empty() && unknown.missing() == 0);
    drop(unknown);

    let empty = post("/v1/config/apply", SIGN_IN, 0);
    let read = empty.replacen("POST /v1/config/apply", "GET /v1/config", 1);
    for request in [empty, read] {
        let admitted = admit(&request, &budget, &st).ok().unwrap();
        assert_eq!(st.requests.used(), admitted.fields, "{request}");
    }
}

#[test]
fn a_body_is_kept_only_to_sign_in_or_from_who_is_signed_in() {
    let st = test_state("adm", "ro");
    for (method, path, more, kept) in [
        ("POST", "/v1/login", "", true),
        ("POST", "/v1/setup", "", true),
        ("PUT", "/v1/login", "", false),
        ("POST", "/v1/logout", "", false),
        ("POST", "/v1/zones/example.test", "", false),
        ("POST", "/v1/zones/example.test", SIGN_IN, true),
        ("GET", "/v1/zones", SIGN_IN, false),
    ] {
        let request = post(path, more, 8).replacen("POST", method, 1) + "1234";
        let mut request = admit(&request, &connections(), &st).ok().unwrap();
        assert_eq!(request.missing(), 4);
        assert!(request.take(b"5678").is_ok());
        assert_eq!(request.missing(), 0);
        let expected: &[u8] = if kept { b"12345678" } else { b"" };
        assert_eq!(&*request.body, expected, "{method} {path} {more}");
        assert_eq!(status(request.take(b"9").map(|()| request)), "400");
    }
}

#[test]
fn what_follows_a_request_is_not_part_of_it() {
    let st = test_state("adm", "ro");
    for length in [0, 2] {
        let budget = connections();
        let request = post("/v1/config/apply", SIGN_IN, length) + "{}GET / HTTP/1.1";
        let admitted = admit(&request, &budget, &st).ok().unwrap();
        assert_eq!(
            (&admitted.body[..], admitted.missing()),
            (&b"{}"[..length], 0)
        );
    }
}

#[test]
fn a_request_whose_body_was_dropped_changes_nothing() {
    let stranger = test_state("other", "ro");
    let request = post("/v1/config/apply", SIGN_IN, 2) + "{}";
    let request = admit(&request, &connections(), &stranger).ok().unwrap();
    assert!(!request.signed_in && request.missing() == 0);
    let st = test_state("adm", "ro");
    let Outcome::Response(response) = answer(request, &st) else {
        panic!("대시보드를 열었습니다");
    };
    assert_eq!(response.into_parts().0, "401");
    let audited = written(|out| st.audit.write_json(out));
    assert!(audited.contains("/v1/config/apply"), "{audited}");
    assert!(audited.contains("\"status\":401"), "{audited}");
}

#[test]
fn only_a_signed_in_answer_is_paid_by_the_requests() {
    let st = test_state("adm", "ro");
    let json = format!("{SIGN_IN}Content-Type: application/json\r\n");
    let simulate = post("/v1/policies/simulate", &json, 2) + "{}";
    set_acme_http01("unpaid", "unpaid.thumbprint");
    let challenge = "GET /.well-known/acme-challenge/unpaid HTTP/1.1\r\nHost: localhost\r\n\r\n";
    for (request, signed_in) in [(simulate, true), (challenge.to_string(), false)] {
        let request = admit(&request, &connections(), &st).ok().unwrap();
        let Outcome::Response(response) = answer(request, &st) else {
            panic!("대시보드를 열었습니다");
        };
        let (status, _, body) = response.into_parts();
        assert_eq!(status, "200");
        assert!(!body.is_empty());
        let paid = if signed_in { body.len() } else { 0 };
        assert_eq!(st.requests.used(), paid, "{signed_in}");
    }
    clear_acme_http01("unpaid");
}

#[test]
fn a_sign_in_with_a_field_it_does_not_have_is_refused() {
    let st = test_state("adm", "ro");
    let body = r#"{"user":"alice","password":"x","remember":true}"#;
    let request = post(
        "/v1/login",
        "Content-Type: application/json\r\n",
        body.len(),
    ) + body;
    let request = admit(&request, &connections(), &st).ok().unwrap();
    let Outcome::Response(response) = answer(request, &st) else {
        panic!("대시보드를 열었습니다");
    };
    let (status, _, body) = response.into_parts();
    let text = std::str::from_utf8(&body).unwrap();
    assert_eq!(status, "400", "{text}");
    assert!(text.contains("`remember`"), "{text}");
}

#[test]
fn a_dashboard_pays_for_its_head_alone() {
    let st = test_state("adm", "ro");
    let request = "GET /v1/dashboard/ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: onetdns.v1\r\n\
         Authorization: Bearer adm\r\n\r\n";
    let Ok(admitted) = admit(request, &connections(), &st) else {
        panic!("대시보드를 거절했습니다");
    };
    let Outcome::Dashboard(subscriber) = answer(admitted, &st) else {
        panic!("대시보드를 열지 않았습니다");
    };
    assert_eq!(st.requests.used(), field_bytes(request.len()));
    drop(subscriber);
    assert_eq!(st.requests.used(), 0);
}

#[test]
fn a_body_past_the_whole_budget_is_refused_before_it_comes() {
    let st = test_state("adm", "ro");
    let before = control_error_count("body_too_large");
    for more in [SIGN_IN, ""] {
        let ask = |length| {
            let request = post("/v1/login", more, length);
            (request.len(), status(admit(&request, &connections(), &st)))
        };
        let (head_len, all) = ask(TEST_REQUEST_BYTES);
        assert_eq!(all, "413");
        let room = TEST_REQUEST_BYTES - field_bytes(head_len);
        assert_eq!(ask(room), (head_len, "admitted"));
        assert_eq!(ask(room + 1), (head_len, "413"));
    }
    assert!(control_error_count("body_too_large") >= before + 4);

    let scarce = Arc::new(Budget::new(TEST_REQUEST_BYTES / 2));
    let ask = |more| {
        let request = post("/v1/login", more, TEST_REQUEST_BYTES / 2);
        status(admit(&request, &scarce, &st))
    };
    assert_eq!((ask(SIGN_IN), ask("")), ("admitted", "413"));
}

#[test]
fn a_body_past_its_part_of_an_overspent_budget_is_turned_away() {
    let st = test_state("adm", "ro");
    let keep = |bytes: usize| {
        let request = post("/v1/config/apply", SIGN_IN, bytes);
        let mut request = admit(&request, &connections(), &st).ok().unwrap();
        assert!(request.take(&vec![b'x'; bytes]).is_ok());
        request
    };
    let mut large = keep(TEST_REQUEST_BYTES / 2);
    let mut small = keep(TEST_REQUEST_BYTES / 8);
    let other = Share::new(st.requests.clone());
    other.charge(0, TEST_REQUEST_BYTES / 2);
    let before = control_error_count("request_budget");
    assert!(matches!(large.take(b""), Err(Halt::Overloaded)));
    assert!(control_error_count("request_budget") > before);
    assert!(small.take(b"").is_ok(), "몫 안의 요청을 돌려보냈습니다");
    drop(other);
    assert!(large.take(b"").is_ok(), "여유가 있는데 돌려보냈습니다");
}

#[test]
fn a_full_budget_admits_only_what_fits_its_part() {
    let st = test_state("adm", "ro");
    let other = Share::new(st.requests.clone());
    assert!(other.resize(0, TEST_REQUEST_BYTES));
    let ask = |fill: usize| {
        let request = post("/v1/config/apply", SIGN_IN, 4) + "{}{}";
        let request = request.replacen("Host", &format!("X: {}\r\nHost", "x".repeat(fill)), 1);
        status(admit(&request, &connections(), &st))
    };
    assert_eq!(ask(1), "admitted");
    assert_eq!(ask(TEST_REQUEST_BYTES / 6), "503");
}

#[test]
fn a_body_of_unknown_length_is_bounded_by_the_budget() {
    let st = test_state("adm", "ro");
    let lines = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", "/v1/config/apply"),
        ("authorization", "Bearer adm"),
    ];
    let mut request = over_http2(&lines, &st).ok().unwrap();
    assert!(request.take(b"{}").is_ok());
    assert_eq!(request.missing(), 0);
    let past = request.take(&vec![b'x'; TEST_REQUEST_BYTES - 2]);
    assert_eq!(status(past.map(|()| request)), "413");
}

#[test]
fn a_request_that_ends_short_of_its_length_is_refused() {
    let st = test_state("adm", "ro");
    let lines = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", "/v1/cache/flush"),
        ("authorization", "Bearer adm"),
        ("content-type", "application/json"),
        ("content-length", "3"),
    ];
    for (body, expected) in [("{}", "400"), ("{} ", "200")] {
        let mut request = over_http2(&lines, &st).ok().unwrap();
        request.take(body.as_bytes()).ok().unwrap();
        let Outcome::Response(response) = answer(request, &st) else {
            panic!("요청에 답하지 않았습니다");
        };
        assert_eq!(response.into_parts().0, expected, "{body:?}");
    }
}

#[test]
fn a_request_over_http2_is_read_as_one_over_http1() {
    let st = test_state("adm", "ro");
    let start = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "localhost"),
        (":path", "/v1/config/diff?x=1"),
    ];
    let with = |more: &[(&'static str, &'static str)]| [&start[..], more].concat();
    let fields = with(&[
        ("host", "localhost"),
        ("authorization", "Bearer adm"),
        ("cookie", "theme=dark"),
        ("cookie", "onetdns_session=token-a"),
        ("prefer", "respond-async"),
        ("if-match", "*"),
        ("if-none-match", "*"),
        ("content-length", "4"),
    ]);
    let request = over_http2(&fields, &st).ok().unwrap();
    assert_eq!(request.head.path(), "/v1/config/diff");
    assert_eq!(request.head.cookie, "theme=dark; onetdns_session=token-a");
    assert_eq!(request.session, "token-a");
    assert!(matches!(
        request.caller.filter_apply,
        FilterApply::Background
    ));
    assert!(request.caller.if_match.is_some() && request.caller.create_only);
    assert_eq!(request.missing(), 4);

    for (at, line, expected) in [
        (0, (":method", "BREW"), "501"),
        (0, (":method", "GE T"), "400"),
        (2, (":authority", "evil.example"), "421"),
        (3, (":path", "/a b"), "400"),
        (3, (":path", "/a#b"), "400"),
        (3, (":path", "*"), "400"),
    ] {
        let mut lines = start;
        lines[at] = line;
        assert_eq!(status(over_http2(&lines, &st)), expected, "{line:?}");
    }
    let raw = [(b"x-test".as_slice(), b"\xff".as_slice())];
    let broken = Incoming::of_http2(raw.into_iter(), Share::new(connections()), conn(), &st);
    assert_eq!(status(broken), "400");
}

#[test]
fn a_change_a_browser_signs_with_its_cookie_needs_the_csrf_header() {
    let mut st = test_state("adm", "ro");
    st.auth = Arc::new(Auth::new(vec![], vec![]).with_users(vec![UserCred {
        name: "alice".to_string(),
        hash: hash_eventually("s3cret-passphrase").into(),
        role: Role::Admin,
    }]));
    let Ok((session, _, _)) = login_eventually(&st.auth, "alice", "s3cret-passphrase") else {
        panic!("login");
    };
    let refused = Some(("403 Forbidden", "CSRF check failed"));
    for (method, path, more, expected) in [
        ("POST", "/v1/cache/flush", "", refused),
        ("DELETE", "/v1/zones/a.test", "", refused),
        ("POST", "/v1/cache/flush", "X-OnetDNS-CSRF: 0\r\n", refused),
        ("POST", "/v1/cache/flush", "X-OnetDNS-CSRF: 1\r\n", None),
        ("POST", "/v1/cache/flush", SIGN_IN, None),
        ("POST", "/v1/login", "", None),
        ("GET", "/v1/stats", "", None),
    ] {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nCookie: onetdns_session={session}\r\n\
             {more}\r\n"
        );
        let refusal = match admit(&request, &connections(), &st) {
            Err(Halt::Refused(status, reason)) => Some((status, reason)),
            Err(Halt::Overloaded) => panic!("예산이 넉넉합니다"),
            Ok(_) => None,
        };
        assert_eq!(refusal, expected, "{method} {path} {more}");
    }
}

#[test]
fn a_request_in_chunks_is_refused() {
    let st = test_state("adm", "ro");
    let more = format!("{SIGN_IN}Transfer-Encoding: chunked\r\n");
    let request = post("/v1/cache/flush", &more, 0);
    assert_eq!(status(admit(&request, &connections(), &st)), "400");
}

#[test]
fn only_an_acme_challenge_may_come_under_any_host() {
    let st = test_state("adm", "ro");
    let ask = |line: &str| {
        let request = format!("{line} HTTP/1.1\r\nHost: dns.example\r\n\r\n");
        let errors = control_error_count("host_not_loopback");
        let answer = status(admit(&request, &connections(), &st));
        (answer, control_error_count("host_not_loopback") > errors)
    };
    let challenge = "/.well-known/acme-challenge/token";
    assert_eq!(ask(&format!("GET {challenge}")), ("admitted", false));
    assert_eq!(ask(&format!("POST {challenge}")), ("421", true));
    assert_eq!(ask("GET /.well-known/other"), ("421", true));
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
