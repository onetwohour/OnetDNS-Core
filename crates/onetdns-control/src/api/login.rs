//! First-run setup, sign-in, sign-out, and the auth status endpoint.

use onetdns_core::{json, MutexExt};

use super::admission::SharedTcp;
use super::audit::{audit_identity, bearer_actor, login_actor};
use super::auth::{Refusal, Role, SESSION_ABSOLUTE_TTL_MS};
use super::caller::Caller;
use super::http::{session_cookie_header, write_simple};
use super::route::{control_mutation_lock, status_code};
use super::AppState;

/// Creates the first admin account; open only while there is none, and closed for good after.
/// Signs the new account in so the first screen does not ask again. Two requests interleaving
/// between check and add would create two admins: the control-plane mutation lock guards the
/// config write and `add_first_user` the in-memory add.
#[expect(clippy::too_many_lines)]
pub(super) fn handle_setup(
    stream: SharedTcp,
    body: &str,
    caller: &Caller,
    st: &AppState,
) -> std::io::Result<()> {
    let peer_s = caller.label();
    let refuse = |stream, status: &str, message: &str| {
        write_simple(
            stream,
            status,
            "application/json",
            "",
            format!("{{\"ok\":false,\"error\":{}}}", json::escape(message)),
        )
    };

    if st.auth.has_users() {
        st.audit
            .record_actor(None, "anonymous", "POST", "/v1/setup", &peer_s, 409);
        return refuse(
            stream,
            "409 Conflict",
            "An account already exists. Sign in, or change the password from the account page",
        );
    }

    let parsed = json::parse(body).ok();
    let field = |key: &str| {
        parsed
            .as_ref()
            .and_then(|value| value.get(key))
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string()
    };
    let name = field("user").trim().to_string();
    let password = field("password");

    // Hashing is expensive, so check the code first.
    if !st.auth.setup_code_matches(&field("code")) {
        st.audit
            .record_actor(None, "anonymous", "POST", "/v1/setup", &peer_s, 403);
        let message = match setup_code_location(st, caller) {
            Some(file) => format!("The setup code does not match. Copy it from {file}"),
            None => "OnetDNS has no setup code to check. Restart OnetDNS; it writes a new code next to its configuration file".to_string(),
        };
        return refuse(stream, "403 Forbidden", &message);
    }

    if name.is_empty() || name.chars().count() > 64 {
        return refuse(
            stream,
            "400 Bad Request",
            "Username must be 1 to 64 characters",
        );
    }
    if name
        .chars()
        .any(|c| c.is_control() || c == '"' || c == '\\' || c == '\'')
    {
        return refuse(
            stream,
            "400 Bad Request",
            "Username cannot contain quotes or control characters",
        );
    }
    let hash = match crate::password::hash_password(&password) {
        Ok(hash) => hash,
        Err(error) => {
            let status = match error {
                crate::password::PasswordError::Busy => "503 Service Unavailable",
                _ => "400 Bad Request",
            };
            return refuse(stream, status, &error.to_string());
        }
    };
    // Lock only the config write; holding it through the slow sign-in KDF would stall every other
    // control-plane change.
    {
        let _guard = control_mutation_lock().lock_recover();
        if st.auth.has_users() {
            return refuse(
                stream,
                "409 Conflict",
                "An account already exists. Sign in, or change the password from the account page",
            );
        }
        if let Err(error) = (st.controls.user_create)(&name, &hash) {
            st.audit
                .record_actor(None, "anonymous", "POST", "/v1/setup", &peer_s, 500);
            return refuse(stream, "500 Internal Server Error", &error);
        }
        // The config write may already have added the account through hot apply, so a false here is
        // not a failure; opening the session below checks the account exists.
        st.auth.add_first_user(name.clone(), hash);
        st.auth.clear_setup_code();
    }

    st.audit.record_actor(
        Some(Role::Admin),
        &audit_identity(&name, "authenticated-user"),
        "POST",
        "/v1/setup",
        &peer_s,
        200,
    );
    onetdns_core::warn!(
        event = "console.first_admin_created",
        user = %name,
        peer = %peer_s,
        "Created the first dashboard admin account; this setup path is now closed"
    );

    match st.auth.start_session_for(&name) {
        Some((token, role)) => {
            let cookie = session_cookie_header(caller, &token, SESSION_ABSOLUTE_TTL_MS / 1000);
            let resp = format!(
                "{{\"ok\":true,\"user\":{},\"role\":{}}}",
                json::escape(&name),
                json::escape(role.as_str())
            );
            write_simple(stream, "200 OK", "application/json", &cookie, &resp)
        }
        None => refuse(
            stream,
            "500 Internal Server Error",
            "The account was created but sign-in failed. Sign in again with the new account",
        ),
    }
}

/// Auth status, which decides what the sign-in screen shows.
pub(super) fn handle_auth(
    stream: SharedTcp,
    auth: &str,
    session: &str,
    caller: &Caller,
    st: &AppState,
) -> std::io::Result<()> {
    let peer_s = caller.label();
    let bearer = auth
        .strip_prefix("Bearer ")
        .filter(|value| !value.is_empty())
        .unwrap_or("");
    if let Some(role) = bearer
        .is_empty()
        .then(|| st.auth.role_for_session(session))
        .flatten()
    {
        let user = st.auth.session_name(session).unwrap_or_default();
        st.audit.record_actor(
            Some(role),
            &audit_identity(&user, "authenticated-user"),
            "GET",
            "/v1/auth",
            &peer_s,
            200,
        );
        let body = auth_status_body(st, caller, true, role.as_str(), &user);
        return write_simple(stream, "200 OK", "application/json", "", &body);
    }

    // Control tokens are for the API: a valid token learns its role but gets no session cookie.
    // A cookie would turn a value no one memorizes into a browser credential, and one leaked token
    // would open the whole console.
    if let Some(role) = st.auth.role_for(bearer) {
        let actor = bearer_actor(bearer);
        st.audit
            .record_actor(Some(role), &actor, "GET", "/v1/auth", &peer_s, 200);
        let body = auth_status_body(st, caller, true, role.as_str(), &actor);
        return write_simple(stream, "200 OK", "application/json", "", &body);
    }

    // Unauthenticated status checks are not audited; anyone can send them, and they would push
    // real entries out of the fixed-size audit log.
    let body = auth_status_body(st, caller, false, "none", "");
    write_simple(stream, "200 OK", "application/json", "", &body)
}

/// The full path can contain an account name, so a public origin gets only the file name.
fn setup_code_location(st: &AppState, caller: &Caller) -> Option<String> {
    let file = st.auth.setup_code_file()?;
    if !caller.public() {
        return Some(file);
    }
    std::path::Path::new(&file)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
}

/// Shared by `handle_auth` and direct `route()` calls so the two cannot drift.
pub(super) fn auth_status_body(
    st: &AppState,
    caller: &Caller,
    authenticated: bool,
    role: &str,
    user: &str,
) -> String {
    let setup_code_file = if st.auth.has_users() {
        None
    } else {
        setup_code_location(st, caller)
    };
    format!(
        "{{\"login_enabled\":{},\"authenticated\":{},\"role\":{},\"user\":{},\"setup_code_file\":{},\"route\":\"{}\"}}",
        st.auth.has_users(),
        authenticated,
        json::escape(role),
        json::escape(user),
        setup_code_file.map_or_else(|| "null".to_string(), |file| json::escape(&file)),
        caller.route.name()
    )
}

/// Failure reasons stay vague; telling a missing user from a wrong password would let callers
/// enumerate account names.
pub(super) fn handle_login(
    stream: SharedTcp,
    body: &str,
    caller: &Caller,
    st: &AppState,
) -> std::io::Result<()> {
    let peer_s = caller.label();
    let j = json::parse(body).ok();
    let field = |k: &str| {
        j.as_ref()
            .and_then(|v| v.get(k))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let user = field("user");
    let password = field("password");
    let (token, role, name) = match st.auth.login(&caller.login_source(), &user, &password) {
        Ok(signed_in) => signed_in,
        Err(refusal) => {
            let (status, retry_after, body) = refusal_answer(&refusal).unwrap_or((
                "401 Unauthorized",
                None,
                "{\"ok\":false,\"error\":\"Incorrect username or password\"}".to_string(),
            ));
            let actor = login_actor(&st.auth, &user);
            st.audit.record_actor(
                None,
                &actor,
                "POST",
                "/v1/login",
                &peer_s,
                status_code(status),
            );
            let headers =
                retry_after.map_or_else(String::new, |secs| format!("Retry-After: {secs}\r\n"));
            return write_simple(stream, status, "application/json", &headers, &body);
        }
    };
    st.audit.record_actor(
        Some(role),
        &audit_identity(&name, "authenticated-user"),
        "POST",
        "/v1/login",
        &peer_s,
        200,
    );
    let cookie = session_cookie_header(caller, &token, SESSION_ABSOLUTE_TTL_MS / 1000);
    let resp = format!(
        "{{\"ok\":true,\"user\":{},\"role\":{}}}",
        json::escape(&name),
        json::escape(role.as_str())
    );
    write_simple(stream, "200 OK", "application/json", &cookie, &resp)
}

/// Status, seconds to wait and body for a password that was not checked, the same for sign-in and
/// password change. `None` for a wrong password, which each answers its own way.
pub(super) fn refusal_answer(refusal: &Refusal) -> Option<(&'static str, Option<u64>, String)> {
    match refusal {
        Refusal::Wrong => None,
        Refusal::Wait(secs) => Some((
            "429 Too Many Requests",
            Some(*secs),
            format!(
                "{{\"ok\":false,\"error\":\"Too many wrong passwords\",\"retry_after\":{secs}}}"
            ),
        )),
        Refusal::Locked => Some((
            "423 Locked",
            None,
            "{\"ok\":false,\"error\":\"This password is locked after too many wrong attempts. Set a new one to sign in\"}"
                .to_string(),
        )),
        Refusal::Busy => Some((
            "503 Service Unavailable",
            Some(1),
            "{\"ok\":false,\"error\":\"Too many password checks. Try again shortly\"}".to_string(),
        )),
    }
}

pub(super) fn handle_logout<'a>(
    stream: SharedTcp,
    sessions: impl Iterator<Item = &'a str>,
    caller: &Caller,
    st: &AppState,
) -> std::io::Result<()> {
    for session in sessions {
        st.auth.logout(session);
    }
    let clear = session_cookie_header(caller, "", 0);
    write_simple(
        stream,
        "200 OK",
        "application/json",
        &clear,
        "{\"ok\":true}",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::Arc;

    use onetdns_core::memory::Budget;
    use onetdns_core::test_sockets::{deadline_accept, deadline_connect};
    use onetdns_core::SnapshotCell;

    use crate::api::audit::AuditLog;
    use crate::api::auth::{Auth, UserCred};
    use crate::api::caller::{ProxyPolicy, Route};
    use crate::api::controls::{Controls, FilterApply};
    use crate::api::route::route;
    use crate::api::testing::{
        call, exchange, handle_conn, hash_eventually, login_eventually, proxied_policy, test_state,
        TEST_REQUEST_BYTES,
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

    fn setup_request(st: &AppState, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let request = format!(
            "POST /v1/setup HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        );
        std::thread::scope(|scope| {
            scope.spawn(|| handle_conn(deadline_accept(&listener), st).unwrap());
            let mut client = deadline_connect(addr);
            client.write_all(request.as_bytes()).unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            let mut response = String::new();
            std::io::Read::read_to_string(&mut client, &mut response).unwrap();
            response
        })
    }

    /// Retries the 503 that comes while other tests are hashing passwords; it does not consume
    /// the setup code.
    fn setup_request_eventually(st: &AppState, body: &str) -> String {
        loop {
            let response = setup_request(st, body);
            if !response.starts_with("HTTP/1.1 503") {
                return response;
            }
        }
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
        let first = setup_request_eventually(&st, body);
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

        let second = setup_request(
            &st,
            "{\"user\":\"other\",\"password\":\"another-long-secret\"}",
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
        let st =
            state_without_accounts(Box::new(|_, _| panic!("거부된 요청이 설정 파일에 닿았다")));
        for body in [
            "{\"user\":\"\",\"password\":\"correct-horse-battery\",\"code\":\"test-setup-code\"}",
            "{\"user\":\"owner\",\"password\":\"short\",\"code\":\"test-setup-code\"}",
            "{\"user\":\"ow\\\"ner\",\"password\":\"correct-horse-battery\",\"code\":\"test-setup-code\"}",
        ] {
            let response = setup_request(&st, body);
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
        let response = loop {
            let response = exchange(&st, &login);
            if !response.starts_with("HTTP/1.1 503") {
                break response;
            }
        };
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
        assert!(exchange(&st, &auth_request("__Host-onetdns_session"))
            .contains("\"authenticated\":true"));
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

        let response = loop {
            let response = exchange(&st, &setup(TEST_SETUP_CODE));
            if !response.starts_with("HTTP/1.1 503") {
                break response;
            }
        };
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
            format!(
                "{{\"user\":\"owner\",\"password\":\"correct-horse-battery\",\"code\":\"{code}\"}}"
            )
        };
        for wrong in ["", "wrong-code"] {
            let response = setup_request(&st, &body(wrong));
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

        let response = setup_request_eventually(&st, &body(TEST_SETUP_CODE));
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert_eq!(*created.lock_recover(), 1);
        assert!(
            st.auth.setup_code_file().is_none(),
            "계정을 만든 뒤에도 설정 코드가 남음"
        );

        let without_code = state_without_accounts(Box::new(|_, _| panic!("코드 없이 계정을 만듦")));
        without_code.auth.clear_setup_code();
        let response = setup_request(&without_code, &body(TEST_SETUP_CODE));
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    }
}
