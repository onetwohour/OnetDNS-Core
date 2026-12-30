use super::*;
use std::sync::Arc;

use onetdns_core::memory::Budget;
use onetdns_core::SnapshotCell;

use crate::api::audit::AuditLog;
use crate::api::auth::{Auth, UserCred};
use crate::api::caller::{ProxyPolicy, Route};
use crate::api::controls::{Controls, FilterApply};
use crate::api::route::route;
use crate::api::testing::{
    call, exchange, exchange_eventually, hash_eventually, login_eventually, proxied_policy,
    test_state, TEST_REQUEST_BYTES,
};
use crate::metrics::{channel, PersistOpts, RecorderOpts};

const TEST_SETUP_CODE: &str = "test-setup-code";
const TEST_SETUP_FILE: &str = "/etc/onetdns/setup-code.txt";

/// Reproduces the first-run screen: no accounts and a setup code issued.
fn state_without_accounts(
    user_create: Box<dyn Fn(&str, &str) -> Result<String, String> + Send + Sync>,
) -> AppState {
    let base = test_state("adm", "ro");
    let mut controls = Controls::noop();
    controls.user_create = user_create;
    let auth = Auth::new(vec![], vec![]);
    auth.set_setup_code(TEST_SETUP_CODE, TEST_SETUP_FILE.to_string());
    AppState {
        auth: Arc::new(auth),
        controls: Arc::new(controls),
        ..base
    }
}

fn setup_request(body: &str) -> String {
    format!(
        "POST /v1/setup HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

#[test]
/// Left open after an account exists, anyone could add another admin.
fn first_run_setup_creates_one_admin_and_then_closes() {
    let created = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, String)>::new()));
    let seen = created.clone();
    let st = state_without_accounts(Box::new(move |name, hash| {
        seen.lock_recover()
            .push((name.to_string(), hash.to_string()));
        Ok("{\"created\":true}".to_string())
    }));
    assert!(
        !st.auth.has_users(),
        "테스트는 계정이 없는 상태에서 시작한다"
    );

    let body =
        "{\"user\":\"owner\",\"password\":\"correct-horse-battery\",\"code\":\"test-setup-code\"}";
    let first = exchange_eventually(&st, &setup_request(body));
    assert!(
        first.starts_with("HTTP/1.1 200 OK"),
        "첫 계정 만들기가 실패함: {}",
        first.lines().next().unwrap_or_default()
    );
    assert!(
        first.contains("Set-Cookie: onetdns_session="),
        "계정을 만들고 로그인되지 않음: {first}"
    );
    assert_eq!(
        created.lock_recover().len(),
        1,
        "설정 파일 기록이 한 번이 아님"
    );

    let second = exchange(
        &st,
        &setup_request("{\"user\":\"other\",\"password\":\"another-long-secret\"}"),
    );
    assert!(
        second.starts_with("HTTP/1.1 409 Conflict"),
        "계정이 생긴 뒤에도 설정 경로가 열려 있음: {}",
        second.lines().next().unwrap_or_default()
    );
    assert_eq!(
        created.lock_recover().len(),
        1,
        "닫힌 뒤에도 설정 파일을 다시 고침"
    );
}

#[test]
fn first_run_setup_rejects_weak_credentials() {
    let st = state_without_accounts(Box::new(|_, _| panic!("거부된 요청이 설정 파일에 닿았다")));
    for body in [
        "{\"user\":\"\",\"password\":\"correct-horse-battery\",\"code\":\"test-setup-code\"}",
        "{\"user\":\"owner\",\"password\":\"short\",\"code\":\"test-setup-code\"}",
        "{\"user\":\"ow\\\"ner\",\"password\":\"correct-horse-battery\",\"code\":\"test-setup-code\"}",
    ] {
        let response = exchange(&st, &setup_request(body));
        assert!(
            response.starts_with("HTTP/1.1 400 Bad Request"),
            "{body} 가 거부되지 않음: {}",
            response.lines().next().unwrap_or_default()
        );
    }
}

fn call_session(st: &AppState, m: &str, p: &str, session: &str, body: &str) -> (u16, String) {
    let answer = route(m, p, "", session, body, &Caller::direct(None), st);
    (
        status_code(answer.status),
        String::from_utf8(answer.body.into_owned()).expect("텍스트 응답"),
    )
}

#[test]
fn user_login_session_grants_role_and_logout_revokes() {
    let auth = Auth::new(vec!["adm".into()], vec![]).with_users(vec![UserCred {
        name: "alice".into(),
        hash: hash_eventually("s3cret-passphrase").into(),
        role: Role::Admin,
    }]);

    let Ok((token, role, name)) = login_eventually(&auth, "alice", "s3cret-passphrase") else {
        panic!("login ok");
    };
    assert_eq!(role, Role::Admin);
    assert_eq!(name, "alice");
    assert_eq!(auth.role_for_session(&token), Some(Role::Admin));

    let st = AppState {
        stats: {
            let (_r, s) = channel(8, 100, 0, RecorderOpts::default(), PersistOpts::default());
            s
        },
        auth: Arc::new(auth),
        audit: AuditLog::new(100),
        controls: Arc::new(Controls::noop()),
        readiness: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        proxy: Arc::new(SnapshotCell::from_pointee(ProxyPolicy::default())),
        requests: Arc::new(Budget::new(TEST_REQUEST_BYTES)),
    };
    let Ok((session, _, _)) = login_eventually(st.auth.as_ref(), "alice", "s3cret-passphrase")
    else {
        panic!("login ok");
    };
    assert_eq!(call_session(&st, "GET", "/v1/stats", &session, "").0, 200);

    st.auth.logout(&session);
    assert_eq!(call_session(&st, "GET", "/v1/stats", &session, "").0, 401);

    // Last, since a wrong password makes this network wait before the next attempt.
    assert_eq!(
        login_eventually(st.auth.as_ref(), "alice", "nope").err(),
        Some(Refusal::Wrong)
    );
    assert_eq!(
        login_eventually(st.auth.as_ref(), "bob", "s3cret-passphrase").err(),
        Some(Refusal::Wrong)
    );
}

#[test]
fn a_control_token_never_becomes_a_browser_session() {
    let st = test_state("adm", "ro");
    let (code, body) = call(&st, "GET", "/v1/auth", "adm", "");
    assert_eq!(code, 200);
    assert!(
        body.contains("\"authenticated\":true"),
        "API 호출자에게는 역할을 알려 줍니다: {body}"
    );
    assert!(
        st.auth.role_for_session("adm").is_none(),
        "토큰 값 자체가 세션으로 통해서는 안 됩니다"
    );
}

#[test]
/// The dashboard reads `route` to tell which listener address it is on.
fn auth_status_names_the_route_a_request_took() {
    let st = test_state("adm", "ro");
    for (route, name) in [
        (Route::Local, "local"),
        (Route::Proxied { client: None }, "proxy"),
        (Route::Https, "https"),
    ] {
        let caller = Caller {
            peer: None,
            route,
            filter_apply: FilterApply::Wait,
            if_match: None,
            create_only: false,
        };
        let body = auth_status_body(&st, &caller, false, "none", "");
        assert!(body.contains(&format!("\"route\":\"{name}\"")), "{body}");
    }
}

#[test]
/// The sign-in screen checks this first.
fn auth_status_endpoint_is_public() {
    let st = test_state("adm", "ro");
    let (code, body) = call(&st, "GET", "/v1/auth", "", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"login_enabled\":false"));
    assert!(body.contains("\"authenticated\":false"));
    for _ in 0..3 {
        call(&st, "GET", "/v1/auth", "", "");
    }
    let (_, audit) = call(&st, "GET", "/v1/audit", "adm", "");
    assert!(
        !audit.contains("\"actor\":\"anonymous\""),
        "인증 없는 상태 확인이 감사 기록을 채우면 안 됩니다: {audit}"
    );
}

#[test]
/// Without Secure, a session cookie received over HTTPS would also go out on plain requests.
fn a_proxied_sign_in_gets_a_secure_host_cookie() {
    let mut st = test_state("adm", "ro");
    st.auth = Arc::new(Auth::new(vec![], vec![]).with_users(vec![UserCred {
        name: "alice".into(),
        hash: hash_eventually("s3cret-passphrase").into(),
        role: Role::Admin,
    }]));
    st.proxy = Arc::new(SnapshotCell::from_pointee(proxied_policy()));
    let body = "{\"user\":\"alice\",\"password\":\"s3cret-passphrase\"}";
    let login = format!(
        "POST /v1/login HTTP/1.1\r\nHost: admin.example.com\r\nOrigin: https://admin.example.com\r\n\
         X-Forwarded-For: 198.51.100.7\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = exchange_eventually(&st, &login);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let cookie = response
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .expect("세션 쿠키가 없음");
    assert!(
        cookie.starts_with("__Host-onetdns_session=") && cookie.contains("Secure;"),
        "{cookie}"
    );
    let token = cookie
        .trim_start_matches("__Host-onetdns_session=")
        .split(';')
        .next()
        .unwrap();

    let auth_request = |cookie_name: &str| {
        format!(
            "GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\nCookie: {cookie_name}={token}\r\n\r\n"
        )
    };
    assert!(
        exchange(&st, &auth_request("__Host-onetdns_session")).contains("\"authenticated\":true")
    );
    assert!(
        exchange(&st, &auth_request("onetdns_session")).contains("\"authenticated\":false"),
        "HTTPS 출처에서 Secure가 아닌 쿠키 이름을 받음"
    );
}

#[test]
fn first_account_setup_through_the_proxy_needs_the_code() {
    let mut st = state_without_accounts(Box::new(|_, _| Ok("{}".to_string())));
    st.proxy = Arc::new(SnapshotCell::from_pointee(proxied_policy()));
    let setup = |code: &str| {
        let body = format!(
            "{{\"user\":\"owner\",\"password\":\"correct-horse-battery\",\"code\":\"{code}\"}}"
        );
        format!(
            "POST /v1/setup HTTP/1.1\r\nHost: admin.example.com\r\nOrigin: https://admin.example.com\r\n\
             X-Forwarded-For: 198.51.100.7\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
    };

    let auth = exchange(
        &st,
        "GET /v1/auth HTTP/1.1\r\nHost: admin.example.com\r\n\r\n",
    );
    assert!(
        auth.contains("\"setup_code_file\":\"setup-code.txt\""),
        "공개 경로에 설정 코드 파일 이름이 없거나 전체 경로가 나감: {auth}"
    );

    let wrong = exchange(&st, &setup("wrong-code"));
    assert!(wrong.starts_with("HTTP/1.1 403"), "{wrong}");
    assert!(
        !wrong.contains(TEST_SETUP_FILE) && wrong.contains("setup-code.txt"),
        "공개 경로의 오류에 전체 경로가 나가거나 파일 이름이 없음: {wrong}"
    );
    assert!(!st.auth.has_users());

    let response = exchange_eventually(&st, &setup(TEST_SETUP_CODE));
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(st.auth.has_users());
    assert!(
        response.contains("Set-Cookie: __Host-onetdns_session="),
        "{response}"
    );
}

#[test]
fn first_account_setup_requires_the_one_time_code() {
    let created = std::sync::Arc::new(std::sync::Mutex::new(0usize));
    let seen = created.clone();
    let st = state_without_accounts(Box::new(move |_, _| {
        *seen.lock_recover() += 1;
        Ok("{}".to_string())
    }));
    let body = |code: &str| {
        format!("{{\"user\":\"owner\",\"password\":\"correct-horse-battery\",\"code\":\"{code}\"}}")
    };
    for wrong in ["", "wrong-code"] {
        let response = exchange(&st, &setup_request(&body(wrong)));
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    }
    assert_eq!(*created.lock_recover(), 0, "틀린 코드로 계정을 만듦");

    let status = exchange(&st, "GET /v1/auth HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        status.contains(&format!(
            "\"setup_code_file\":{}",
            json::escape(TEST_SETUP_FILE)
        )),
        "설정 화면에 코드 파일 경로를 알려 주지 않음: {status}"
    );

    let response = exchange_eventually(&st, &setup_request(&body(TEST_SETUP_CODE)));
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(*created.lock_recover(), 1);
    assert!(
        st.auth.setup_code_file().is_none(),
        "계정을 만든 뒤에도 설정 코드가 남음"
    );

    let without_code = state_without_accounts(Box::new(|_, _| panic!("코드 없이 계정을 만듦")));
    without_code.auth.clear_setup_code();
    let response = exchange(&without_code, &setup_request(&body(TEST_SETUP_CODE)));
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
}
