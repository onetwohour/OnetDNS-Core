use super::*;
use std::sync::Arc;

use crate::api::auth::{Auth, Role, UserCred};
use crate::api::controls::Controls;
use crate::api::testing::{
    call, exchange, exchange_bytes, hash_eventually, login_eventually, production_source,
    raw_control_request, test_state,
};

#[test]
/// A shared DoH listener forwards only DASHBOARD_PATHS, so every routed path must be in it.
fn every_routed_path_is_a_dashboard_path() {
    let production = production_source();
    let mut routed = Vec::new();
    for opener in [
        "path == \"/",
        "path.starts_with(\"/",
        "path.strip_prefix(\"/",
        "\", \"/",
    ] {
        for (at, _) in production.match_indices(opener) {
            let literal = &production[at + opener.len() - 1..];
            routed.push(&literal[..literal.find('"').unwrap()]);
        }
    }
    assert!(routed.len() > 20, "라우팅 경로를 찾지 못함: {routed:?}");
    routed.extend(PAGE_FILES.iter().map(|&(path, ..)| path));
    for path in routed {
        assert!(
            onetdns_core::dashboard_path_overlap(path, false).is_some(),
            "{path} 가 DASHBOARD_PATHS 에 없습니다"
        );
    }
}

#[test]
/// Without stripping, one parameter on the console URL gives 404, and a health check calling
/// with `?src=lb` gets 401 and reports the service dead.
fn a_query_string_does_not_change_which_route_answers() {
    for (target, expected) in [
        ("/?utm_source=mail", "HTTP/1.1 200 OK"),
        ("/healthz?src=lb", "HTTP/1.1 200 OK"),
        ("/readyz?probe=1", "HTTP/1.1 200 OK"),
        ("/v1/auth?t=1", "HTTP/1.1 200 OK"),
        ("/nope?x=1", "HTTP/1.1 401 Unauthorized"),
    ] {
        let request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let response = raw_control_request(request.as_bytes());
        assert!(
            response.starts_with(expected),
            "{target} 응답이 {expected}가 아님: {}",
            response.lines().next().unwrap_or_default()
        );
    }
}

#[test]
/// Browsers request this path on their own; a 401 would make admins read their own browser's
/// lines as break-in attempts.
fn the_tab_icon_is_served_without_authentication() {
    let response = raw_control_request(b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "탭 아이콘이 인증을 요구함: {}",
        response.lines().next().unwrap_or_default()
    );
    assert!(
        response.contains("Content-Type: image/svg+xml"),
        "탭 아이콘 형식이 잘못됨: {response}"
    );
}

#[test]
fn plain_text_answers_declare_utf8_on_the_routed_path() {
    let response = raw_control_request(b"GET /nope HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        response.contains("Content-Type: text/plain; charset=utf-8"),
        "라우팅 경로의 한국어 응답에 charset이 없음: {response}"
    );
}

#[test]
/// The parameters come from the query string, and a bad one is a 400 that names it.
fn a_read_only_token_searches_the_query_log() {
    let st = test_state("adm", "ro");
    let (status, body) = call(
        &st,
        "GET",
        "/v1/querylog/search?action=blocked&limit=5",
        "ro",
        "",
    );
    assert_eq!(status, 200, "{body}");
    let page = json::parse(&body).unwrap();
    assert!(page.get("queries").and_then(json::Json::as_array).is_some());
    let (status, body) = call(&st, "GET", "/v1/querylog/search?limit=0", "ro", "");
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("limit"), "{body}");
}

#[test]
fn mutations_are_rejected_until_service_is_ready() {
    let st = test_state("adm", "ro");
    st.readiness
        .store(false, std::sync::atomic::Ordering::Release);
    let (status, body) = call(
        &st,
        "POST",
        "/v1/block",
        "adm",
        r#"{"domain":"example.com"}"#,
    );
    assert_eq!(status, 503);
    assert!(body.contains("settings are being applied"));
    assert_eq!(call(&st, "GET", "/v1/stats", "adm", "").0, 200);
}

#[test]
fn the_history_answers_the_ranges_the_dashboard_offers() {
    let st = test_state("adm", "ro");
    for (range, bucket, points) in [
        (60, 1, 62),
        (300, 5, 62),
        (3_600, 60, 62),
        (86_400, 1_800, 50),
        (604_800, 10_800, 58),
    ] {
        let (status, body) = call(&st, "GET", &format!("/v1/stats/history/{range}"), "ro", "");
        assert_eq!(status, 200, "{body}");
        let body = json::parse(&body).unwrap();
        let number = |key: &str| body.get(key).and_then(|value| value.as_u64()).unwrap();
        assert_eq!(
            (number("range_secs"), number("bucket_secs")),
            (range, bucket)
        );
        let listed = body
            .get("points")
            .and_then(|value| value.as_array())
            .unwrap();
        assert_eq!(listed.len(), points);
        let last = listed[points - 1]
            .get("ts_ms")
            .and_then(|ts| ts.as_u64())
            .unwrap();
        assert!(last < number("now_ms") && number("now_ms") <= last + bucket * 1_000);
        // Nothing was measured, which is not the same as an average of 0.
        assert!(matches!(
            listed[0].get("avg_latency_ms"),
            Some(json::Json::Null)
        ));
    }
    assert_eq!(call(&st, "GET", "/v1/stats/history/61", "ro", "").0, 400);
}

#[test]
fn removed_unversioned_api_namespace_is_not_routed() {
    let st = test_state("adm", "ro");
    for [method, path] in [
        ["GET", "/api/auth"],
        ["POST", "/api/login"],
        ["POST", "/api/logout"],
        ["GET", "/api/dashboard/ws"],
        ["GET", "/api/stats"],
        ["GET", "/api/stats/history/60"],
        ["GET", "/api/metrics"],
        ["GET", "/api/queries"],
        ["GET", "/api/top"],
        ["GET", "/api/audit"],
        ["GET", "/api/backup"],
        ["GET", "/api/plugins"],
        ["POST", "/api/reload"],
        ["POST", "/api/block"],
        ["POST", "/api/allow"],
        ["POST", "/api/restore"],
        ["POST", "/api/service"],
        ["POST", "/api/safesearch"],
        ["POST", "/api/password"],
        ["POST", "/api/querylog/clear"],
    ] {
        assert_eq!(call(&st, method, path, "adm", "{}").0, 404, "{path}");
    }
}

#[test]
fn diagnostic_post_requests_do_not_take_the_mutation_lock() {
    for path in [
        "/v1/config/validate",
        "/v1/config/diff",
        "/v1/config/set/diff",
        "/v1/explain",
        "/v1/policies/simulate",
        "/v1/tls/validate",
        "/v1/tls/revocation-check",
        "/v1/client-setup/stamps",
        "/v1/client-setup/apple-profile",
        "/v1/upstreams/test",
    ] {
        assert!(!is_state_changing_request("POST", path), "{path}");
    }
    assert!(is_state_changing_request("POST", "/v1/config/set"));
    assert!(is_state_changing_request("PATCH", "/v1/clients"));
    assert!(!is_state_changing_request("GET", "/v1/config"));
}

#[test]
fn client_setup_is_admin_only_and_the_profile_keeps_its_media_type() {
    let st = test_state("adm", "ro");
    let profile = |body: &str| {
        route(
            "POST",
            "/v1/client-setup/apple-profile",
            "Bearer adm",
            "",
            body,
            &Caller::direct(None),
            &st,
        )
    };
    let signed = profile("{\"protocol\":\"doh\"}");
    assert_eq!(status_code(signed.status), 200);
    assert_eq!(signed.ctype, "application/x-apple-aspen-config");
    assert!(signed.body.starts_with(b"<plist"));
    let refused = profile("{\"protocol\":\"dot\"}");
    assert_eq!(status_code(refused.status), 400);
    assert_eq!(
        refused.ctype, "application/json",
        "오류가 프로필 형식으로 나갔습니다"
    );
    assert!(refused.body.starts_with(b"{\"error\""));

    assert_eq!(
        call(&st, "POST", "/v1/client-setup/stamps", "adm", "{}").0,
        200
    );
    for path in ["/v1/client-setup/stamps", "/v1/client-setup/apple-profile"] {
        assert_eq!(call(&st, "POST", path, "ro", "{}").0, 403, "{path}");
    }
}

#[test]
fn raft_proposals_use_log_ordering_instead_of_the_http_mutation_lock() {
    assert!(is_state_changing_request("POST", "/v1/cluster/propose"));
    assert!(!requires_control_mutation_lock(
        "POST",
        "/v1/cluster/propose"
    ));
    assert!(requires_control_mutation_lock("POST", "/v1/config/set"));
}

#[test]
fn adding_a_blocklist_locks_only_its_own_save() {
    assert!(is_state_changing_request(
        "POST",
        "/v1/filter/subscriptions"
    ));
    assert!(!requires_control_mutation_lock(
        "POST",
        "/v1/filter/subscriptions"
    ));
    for method in ["PATCH", "DELETE"] {
        assert!(requires_control_mutation_lock(
            method,
            "/v1/filter/subscriptions"
        ));
    }
}

#[test]
fn refreshing_one_list_does_not_hold_up_other_changes() {
    assert!(is_state_changing_request(
        "POST",
        "/v1/filter/subscriptions/refresh"
    ));
    assert!(!requires_control_mutation_lock(
        "POST",
        "/v1/filter/subscriptions/refresh"
    ));
}

#[test]
fn prefer_respond_async_reaches_the_callback() {
    let st = test_state("adm", "ro");
    let request = |extra: &str| {
        let body = "{\"kind\":\"block\",\"rule\":\"x.example\"}";
        format!(
            "POST /v1/filter/rules HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                 Authorization: Bearer adm\r\nContent-Type: application/json\r\n{extra}\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let plain = exchange(&st, &request(""));
    assert!(plain.contains("\"background\":false"), "{plain}");
    let deferred = exchange(&st, &request("Prefer: respond-async\r\n"));
    assert!(deferred.contains("\"background\":true"), "{deferred}");
}

#[test]
fn the_filter_apply_status_is_readable_without_admin_rights() {
    let st = test_state("adm", "ro");
    let (code, body) = call(&st, "GET", "/v1/filter/apply", "ro", "");
    assert_eq!(code, 200);
    assert_eq!(body, "{\"pending\":true,\"error\":null}");
}

#[test]
fn rbac_unauthenticated_401() {
    let st = test_state("adm", "ro");
    assert_eq!(call(&st, "GET", "/v1/stats", "", "").0, 401);
    assert_eq!(call(&st, "GET", "/v1/stats", "wrong", "").0, 401);
}

#[test]
/// The default callback reports no listen address, so only the role check is tested.
fn resolving_a_name_is_allowed_for_readonly_sessions() {
    let st = test_state("adm", "ro");
    assert_ne!(
        call(
            &st,
            "POST",
            "/v1/resolve",
            "ro",
            "{\"qname\":\"example.com\"}"
        )
        .0,
        403,
        "읽기 전용이 이름을 물어보지 못하면 안 됩니다"
    );
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/resolve",
            "",
            "{\"qname\":\"example.com\"}"
        )
        .0,
        401,
        "인증 없이 물어봐서는 안 됩니다"
    );
}

#[test]
/// Read-only callers see the status so the dashboard knows what to show; registering a service
/// that starts on every boot is admin-only. The default callback reports unsupported.
fn boot_service_is_admin_only_and_reports_unsupported_platforms() {
    let st = test_state("adm", "ro");

    let (code, body) = call(&st, "GET", "/v1/system/service", "ro", "");
    assert_eq!(code, 200, "상태 조회는 읽기 전용도 됩니다");
    assert!(
        body.contains("\"supported\":false"),
        "지원하지 않는 운영체제라고 알려야 합니다: {body}"
    );

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/system/service",
            "ro",
            "{\"action\":\"install\"}"
        )
        .0,
        403,
        "읽기 전용이 서비스를 등록해서는 안 됩니다"
    );
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/system/service",
            "",
            "{\"action\":\"install\"}"
        )
        .0,
        401,
        "인증 없이 서비스를 등록해서는 안 됩니다"
    );
    assert_eq!(
        call(&st, "GET", "/v1/system/service", "", "").0,
        401,
        "인증 없이 상태를 봐서는 안 됩니다"
    );

    let (code, body) = call(
        &st,
        "POST",
        "/v1/system/service",
        "adm",
        "{\"action\":\"install\"}",
    );
    assert_eq!(code, 400, "지원하지 않는 곳에서는 실패로 답해야 합니다");
    assert!(
        body.contains("Windows"),
        "어디서 되는지 알려야 합니다: {body}"
    );
}

#[test]
/// A missing version is 400; a version differing from the last check, or a job the current
/// state cannot run, is 409.
fn update_routes_check_roles_and_the_confirmed_version() {
    let st = test_state("adm", "ro");
    assert_eq!(call(&st, "GET", "/v1/system/update", "ro", "").0, 200);
    assert_eq!(call(&st, "GET", "/v1/system/update", "", "").0, 401);
    for path in [
        "/v1/system/update/check",
        "/v1/system/update/apply",
        "/v1/system/update/rollback",
    ] {
        let body = "{\"version\":\"9.9.9\"}";
        assert_eq!(call(&st, "POST", path, "ro", body).0, 403, "{path}");
        assert_eq!(call(&st, "POST", path, "", body).0, 401, "{path}");
    }

    assert_eq!(
        call(&st, "POST", "/v1/system/update/check", "adm", "").0,
        200
    );
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/system/update/apply",
            "adm",
            "{\"version\":\"9.9.9\"}"
        )
        .0,
        200
    );
    for body in ["", "{}", "{\"version\":\"\"}", "{\"version\":9}"] {
        assert_eq!(
            call(&st, "POST", "/v1/system/update/apply", "adm", body).0,
            400,
            "{body}"
        );
    }
    let (code, body) = call(
        &st,
        "POST",
        "/v1/system/update/apply",
        "adm",
        "{\"version\":\"9.9.8\"}",
    );
    assert_eq!(code, 409);
    assert!(body.contains("9.9.9"), "{body}");
    assert_eq!(
        call(&st, "POST", "/v1/system/update/rollback", "adm", "").0,
        409
    );
}

#[test]
/// A node-local job that changes no config; through consensus it would be refused on followers
/// or fail while the config file is unreadable.
fn update_routes_do_not_go_through_cluster_write() {
    let base = test_state("adm", "ro");
    let mut controls = Controls::noop();
    controls.cluster_write = Box::new(|_, _, _, _| {
        (
            "503 Service Unavailable",
            "application/json",
            "{\"error\":\"cluster\"}".to_string(),
        )
    });
    controls.update_check = Box::new(|| Ok("{\"id\":1,\"status\":\"running\"}".to_string()));
    controls.update_apply = Box::new(|_| Ok("{\"id\":2,\"status\":\"running\"}".to_string()));
    controls.update_rollback = Box::new(|| Ok("{\"id\":3,\"status\":\"running\"}".to_string()));
    let st = AppState {
        controls: Arc::new(controls),
        ..base
    };

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/block",
            "adm",
            "{\"domain\":\"example.com\"}"
        )
        .0,
        503,
        "설정을 바꾸는 요청은 합의를 거칩니다"
    );
    for (path, body) in [
        ("/v1/system/update/check", ""),
        ("/v1/system/update/apply", "{\"version\":\"9.9.9\"}"),
        ("/v1/system/update/rollback", ""),
    ] {
        assert_eq!(call(&st, "POST", path, "adm", body).0, 200, "{path}");
    }
}

#[test]
fn rbac_readonly_can_get_but_not_mutate() {
    let st = test_state("adm", "ro");
    assert_eq!(
        call(&st, "GET", "/v1/stats", "ro", "").0,
        200,
        "readonly GET 허용"
    );
    let (code, _) = call(&st, "POST", "/v1/block", "ro", "{\"domain\":\"x.com\"}");
    assert_eq!(code, 403, "readonly POST 금지");
}

#[test]
/// Otherwise someone holding a session could guess the password through a password change.
fn a_wrong_current_password_counts_as_a_wrong_password() {
    let mut st = test_state("adm", "ro");
    st.auth = Arc::new(Auth::new(vec![], vec![]).with_users(vec![UserCred {
        name: "alice".into(),
        hash: hash_eventually("correct horse battery").into(),
        role: Role::Admin,
    }]));
    let Ok((session, _, _)) = login_eventually(&st.auth, "alice", "correct horse battery") else {
        panic!("login ok");
    };
    let body =
        "{\"current_password\":\"a wrong password\",\"new_password\":\"a brand new passphrase\"}";
    let status = loop {
        let status = route(
            "POST",
            "/v1/password",
            "",
            &session,
            body,
            &Caller::direct(None),
            &st,
        )
        .status;
        // Another test checking a password from loopback holds this network's KDF slot.
        if status_code(status) != 503 {
            break status_code(status);
        }
        std::thread::yield_now();
    };
    assert_eq!(status, 403);
    assert_eq!(
        st.auth.wrong_passwords("alice"),
        1,
        "비밀번호 변경에서 틀린 현재 비밀번호를 세지 않았습니다"
    );
}

#[test]
fn rbac_admin_can_mutate_and_is_audited() {
    let st = test_state("adm", "ro");
    let (code, _) = call(&st, "POST", "/v1/block", "adm", "{\"domain\":\"ads.com\"}");
    assert_eq!(code, 200, "admin POST 허용");

    let (_, audit) = call(&st, "GET", "/v1/audit", "adm", "");
    assert!(audit.contains("\"path\":\"/v1/block\""));
    assert!(audit.contains("\"actor\":\"token-"));
    assert!(audit.contains("\"role\":\"admin\""));
    assert!(audit.contains("\"status\":200"));
}

#[test]
fn backup_restore_roundtrip() {
    let st = test_state("adm", "ro");
    call(&st, "POST", "/v1/block", "adm", "{\"domain\":\"a.com\"}");
    call(&st, "POST", "/v1/block", "adm", "{\"domain\":\"b.com\"}");
    let (code, backup) = call(&st, "GET", "/v1/backup", "adm", "");
    assert_eq!(code, 200);
    assert!(backup.contains("a.com") && backup.contains("b.com"));

    let st2 = test_state("adm", "ro");
    let (code, resp) = call(&st2, "POST", "/v1/restore", "adm", &backup);
    assert_eq!(code, 200);
    assert!(resp.contains("\"block\":2"), "복원 후 block 2: {resp}");
}

#[test]
fn zone_crud_roundtrip_and_rbac() {
    let st = test_state("adm", "ro");
    let zone_text = "$ORIGIN api.test.\n@ IN SOA ns1 admin 1 300 60 86400 60\n";

    let (code, body) = call(&st, "PUT", "/v1/zones/api.test", "adm", zone_text);
    assert_eq!(code, 200, "{body}");
    assert!(body.contains("\"origin\":\"api.test\""));

    let (code, body) = call(&st, "GET", "/v1/zones/api.test", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("api.test"));

    assert_eq!(
        call(&st, "PUT", "/v1/zones/api.test", "ro", zone_text).0,
        403
    );
    assert_eq!(call(&st, "DELETE", "/v1/zones/api.test", "ro", "").0, 403);

    assert_eq!(
        call(&st, "PUT", "/v1/zones/api.test", "adm", "bad zone").0,
        400
    );
    assert_eq!(
        call(&st, "POST", "/v1/zones/api.test", "adm", zone_text).0,
        405
    );

    assert_eq!(call(&st, "DELETE", "/v1/zones/api.test", "adm", "").0, 200);
    assert_eq!(call(&st, "GET", "/v1/zones/api.test", "adm", "").0, 404);
    assert_eq!(call(&st, "DELETE", "/v1/zones/api.test", "adm", "").0, 404);
    assert_eq!(
        call(&st, "DELETE", "/v1/zones/listed.test", "adm", "").0,
        409,
        "있는 영역을 거절하면서 없다고 답했습니다"
    );

    let (_, audit) = call(&st, "GET", "/v1/audit", "adm", "");
    assert!(audit.contains("\"path\":\"/v1/zones/api.test\""));
}

#[test]
fn a_put_with_if_none_match_only_creates_a_zone() {
    let st = test_state("adm", "ro");
    let put = |condition: &str, text: &str| {
        exchange(
            &st,
            &format!(
                "PUT /v1/zones/new.test HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                 Authorization: Bearer adm\r\nContent-Type: text/plain\r\n{condition}\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            ),
        )
    };
    let only_new = "If-None-Match: *\r\n";
    assert!(put(only_new, "first").starts_with("HTTP/1.1 200"));
    let refused = put(only_new, "second");
    assert!(refused.starts_with("HTTP/1.1 412"), "{refused}");
    let served = call(&st, "GET", "/v1/zones/new.test", "ro", "").1;
    assert!(
        served.contains("first"),
        "새로 만들기만 하라는 요청이 있는 영역을 바꿨습니다: {served}"
    );
    assert!(put("If-None-Match: \"tag\"\r\n", "third").starts_with("HTTP/1.1 200"));
    assert!(put("", "fourth").starts_with("HTTP/1.1 200"));
}

#[test]
fn effective_config_endpoint() {
    let st = test_state("adm", "ro");
    let (code, body) = call(&st, "GET", "/v1/config/effective", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"mode\""));

    assert_eq!(call(&st, "GET", "/v1/config/effective", "", "").0, 401);
}

#[test]
fn readonly_can_read_backup_not_restore() {
    let st = test_state("adm", "ro");
    assert_eq!(call(&st, "GET", "/v1/backup", "ro", "").0, 200);
    assert_eq!(call(&st, "POST", "/v1/restore", "ro", "{}").0, 403);
}

#[test]
fn jobs_endpoints() {
    let st = test_state("adm", "ro");

    let (code, body) = call(&st, "GET", "/v1/jobs", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"id\":1"));

    assert_eq!(call(&st, "GET", "/v1/jobs/1", "ro", "").0, 200);
    assert_eq!(call(&st, "GET", "/v1/jobs/999", "ro", "").0, 404);
    assert_eq!(call(&st, "GET", "/v1/jobs/abc", "ro", "").0, 400);

    assert_eq!(call(&st, "POST", "/v1/jobs/refresh", "adm", "").0, 200);
    assert_eq!(call(&st, "POST", "/v1/jobs/refresh", "ro", "").0, 403);
    assert_eq!(call(&st, "POST", "/v1/jobs/refresh", "", "").0, 401);
}

#[test]
fn config_apply_rollback_endpoints() {
    let st = test_state("adm", "ro");

    assert_eq!(
        call(&st, "POST", "/v1/config/apply", "adm", "mode=\"personal\"").0,
        200
    );
    assert_eq!(call(&st, "POST", "/v1/config/apply", "adm", "bad").0, 400);

    assert_eq!(call(&st, "POST", "/v1/config/rollback", "adm", "").0, 200);

    assert_eq!(call(&st, "POST", "/v1/config/apply", "ro", "x").0, 403);
    assert_eq!(call(&st, "POST", "/v1/config/rollback", "", "").0, 401);
}

#[test]
fn config_set_and_get_endpoints() {
    let st = test_state("adm", "ro");

    let (code, body) = call(&st, "POST", "/v1/config/set", "adm", "{\"prefetch\":true}");
    assert_eq!(code, 200);
    assert!(body.contains("\"applied\":true"));

    assert_eq!(
        call(&st, "POST", "/v1/config/set", "adm", "{\"bad\":1}").0,
        400
    );

    assert_eq!(
        call(&st, "POST", "/v1/config/set", "ro", "{\"prefetch\":true}").0,
        403
    );
    assert_eq!(
        call(&st, "POST", "/v1/config/set", "", "{\"prefetch\":true}").0,
        401
    );

    assert_eq!(call(&st, "GET", "/v1/config", "ro", "").0, 200);
}

#[test]
fn schema_upstream_test_cache_flush_endpoints() {
    let st = test_state("adm", "ro");

    let (code, body) = call(&st, "GET", "/v1/config/schema", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"keys\""));

    let (c2, b2) = call(
        &st,
        "POST",
        "/v1/upstreams/test",
        "adm",
        "{\"addr\":\"1.1.1.1\"}",
    );
    assert_eq!(c2, 200);
    assert!(b2.contains("\"ok\""));
    assert_eq!(call(&st, "POST", "/v1/upstreams/test", "ro", "{}").0, 403);

    assert_eq!(call(&st, "POST", "/v1/cache/flush", "adm", "").0, 200);
    assert_eq!(call(&st, "POST", "/v1/cache/flush", "ro", "").0, 403);
}

#[test]
/// The body of a client change is closed, so it lists the fields that replace a MAC address.
fn a_client_change_takes_a_new_mac_address() {
    let st = test_state("adm", "ro");
    let body = r#"{"name":"kid","mac":"da:a1:19:00:00:01","new_mac":"06:a1:19:00:00:02"}"#;
    assert_eq!(call(&st, "PATCH", "/v1/clients", "adm", body).0, 200);
    assert_eq!(call(&st, "PATCH", "/v1/clients", "ro", body).0, 403);
    assert_eq!(
        call(
            &st,
            "PATCH",
            "/v1/clients",
            "adm",
            r#"{"name":"kid","macs":[]}"#
        )
        .0,
        400
    );
}

#[test]
fn token_crud_endpoints() {
    let st = test_state("adm", "ro");

    let (code, body) = call(&st, "GET", "/v1/tokens", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"tokens\""));
    assert!(body.contains("\"masked\""));

    let (c2, b2) = call(&st, "POST", "/v1/tokens", "adm", "{\"role\":\"readonly\"}");
    assert_eq!(c2, 200);
    assert!(b2.contains("\"token\""));
    assert!(b2.contains("\"id\""));

    assert_eq!(call(&st, "POST", "/v1/tokens", "ro", "{}").0, 403);

    let (c3, b3) = call(&st, "DELETE", "/v1/tokens", "adm", "{\"id\":\"ab12\"}");
    assert_eq!(c3, 200);
    assert!(b3.contains("\"removed\""));

    assert_eq!(
        call(&st, "DELETE", "/v1/tokens", "ro", "{\"id\":\"x\"}").0,
        403
    );
}

#[test]
#[expect(clippy::too_many_lines)]
fn rewrites_services_access_tls_endpoints() {
    let st = test_state("adm", "ro");

    assert!(call(&st, "GET", "/v1/rewrites", "ro", "")
        .1
        .contains("router.lan"));
    let (c, b) = call(
        &st,
        "POST",
        "/v1/rewrites",
        "adm",
        "{\"domain\":\"x.lan\",\"answer\":\"10.0.0.9\"}",
    );
    assert_eq!(c, 200);
    assert!(b.contains("added"));
    assert_eq!(call(&st, "POST", "/v1/rewrites", "ro", "{}").0, 403);
    assert_eq!(
        call(
            &st,
            "DELETE",
            "/v1/rewrites",
            "adm",
            "{\"domain\":\"x.lan\"}"
        )
        .0,
        200
    );

    assert!(call(&st, "GET", "/v1/services", "ro", "")
        .1
        .contains("youtube"));
    assert!(call(&st, "GET", "/v1/access", "ro", "")
        .1
        .contains("allowed"));
    assert!(call(&st, "GET", "/v1/tls", "ro", "")
        .1
        .contains("configured"));
    assert_eq!(call(&st, "POST", "/v1/tls/validate", "adm", "").0, 200);
    assert_eq!(call(&st, "POST", "/v1/tls/validate", "ro", "").0, 403);

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/tls/configure",
            "adm",
            "{\"cert_path\":\"/c.pem\",\"key_path\":\"/k.pem\"}"
        )
        .0,
        200
    );
    assert_eq!(call(&st, "POST", "/v1/tls/configure", "adm", "{}").0, 400);
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/tls/configure",
            "ro",
            "{\"key_path\":\"/k.pem\"}"
        )
        .0,
        403
    );

    let (code, body) = call(
        &st,
        "POST",
        "/v1/tls/revocation-check",
        "adm",
        "{\"certificate_chain\":\"-----BEGIN CERTIFICATE-----\"}",
    );
    assert_eq!(code, 200);
    assert!(body.contains("\"revoked\""));
    assert_eq!(
        call(&st, "POST", "/v1/tls/revocation-check", "adm", "{}").0,
        400
    );
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/tls/revocation-check",
            "ro",
            "{\"certificate_chain\":\"x\"}"
        )
        .0,
        403
    );

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/acme/issue",
            "adm",
            "{\"account_only\":true}"
        )
        .0,
        200
    );
    assert_eq!(call(&st, "POST", "/v1/acme/issue", "adm", "{}").0, 400);
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/acme/issue",
            "ro",
            "{\"account_only\":true}"
        )
        .0,
        403
    );
}

#[test]
fn resource_endpoints() {
    let st = test_state("adm", "ro");

    let (code, body) = call(&st, "GET", "/v1/filter/subscriptions", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"urls\""));

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/filter/subscriptions",
            "adm",
            "{\"url\":\"https://x/y\"}"
        )
        .0,
        200
    );
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/filter/subscriptions",
            "ro",
            "{\"url\":\"x\"}"
        )
        .0,
        403
    );
    assert_eq!(
        call(&st, "POST", "/v1/filter/subscriptions", "", "x").0,
        401
    );

    assert_eq!(
        call(
            &st,
            "DELETE",
            "/v1/filter/subscriptions",
            "adm",
            "{\"url\":\"x\"}"
        )
        .0,
        200
    );

    assert_eq!(call(&st, "GET", "/v1/clients", "ro", "").0, 200);
    assert_eq!(call(&st, "GET", "/v1/upstreams", "ro", "").0, 200);

    let (code, body) = call(&st, "GET", "/v1/dhcp/leases", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"v4\"") && body.contains("\"v6\""));
    let (code, body) = call(
        &st,
        "POST",
        "/v1/dhcp/leases",
        "adm",
        "{\"identity\":\"mac:aabbccddeeff\",\"mac\":\"aa:bb:cc:dd:ee:ff\",\"ip\":\"192.168.1.100\",\"expiry\":\"9999999999\"}",
    );
    assert_eq!(code, 200);
    assert!(body.contains("\"synced\""), "{body}");

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/dhcp/leases",
            "ro",
            "{\"identity\":\"mac:aabbccddeeff\",\"mac\":\"aa:bb:cc:dd:ee:ff\",\"ip\":\"192.168.1.100\",\"expiry\":\"9999999999\"}"
        )
        .0,
        403
    );
}

#[test]
fn dhcp_static_reservation_crud() {
    let st = test_state("adm", "ro");

    let (code, body) = call(&st, "GET", "/v1/dhcp/static", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"reservations\""));

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/dhcp/static",
            "adm",
            "{\"identity\":\"mac:aabbccddeeff\",\"ip\":\"192.168.1.200\"}"
        )
        .0,
        200
    );

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/dhcp/static",
            "adm",
            "{\"ip\":\"192.168.1.200\"}"
        )
        .0,
        400
    );

    let (code, body) = call(
        &st,
        "POST",
        "/v1/dhcp/static",
        "adm",
        "{\"identity\":\"unsaved\",\"ip\":\"192.168.1.200\"}",
    );
    assert_eq!(
        code, 500,
        "적용했지만 저장하지 못한 변경을 요청 오류로 답했습니다"
    );
    assert!(body.contains("\"error\""));

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/dhcp/static",
            "ro",
            "{\"identity\":\"mac:aabbccddeeff\",\"ip\":\"192.168.1.200\"}"
        )
        .0,
        403
    );

    assert_eq!(
        call(
            &st,
            "DELETE",
            "/v1/dhcp/static",
            "adm",
            "{\"identity\":\"mac:aabbccddeeff\"}"
        )
        .0,
        200
    );
    assert_eq!(
        call(
            &st,
            "DELETE",
            "/v1/dhcp/static",
            "adm",
            "{\"identity\":\"mac:000000000000\"}"
        )
        .0,
        404
    );
}

#[test]
fn clients_upstreams_crud() {
    let st = test_state("adm", "ro");

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/clients",
            "adm",
            "{\"name\":\"kid\",\"ids\":[\"192.168.1.5/32\"]}"
        )
        .0,
        200
    );
    assert_eq!(
        call(&st, "POST", "/v1/clients", "adm", "{\"ids\":[]}").0,
        400
    );
    assert_eq!(
        call(&st, "POST", "/v1/clients", "ro", "{\"name\":\"x\"}").0,
        403
    );
    assert_eq!(call(&st, "POST", "/v1/clients", "", "{}").0, 401);

    assert_eq!(
        call(&st, "DELETE", "/v1/clients", "adm", "{\"name\":\"kid\"}").0,
        200
    );
    assert_eq!(
        call(&st, "DELETE", "/v1/clients", "adm", "{\"name\":\"ghost\"}").0,
        400
    );

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/upstreams",
            "adm",
            "{\"addr\":\"9.9.9.9\"}"
        )
        .0,
        200
    );

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/upstreams",
            "adm",
            "{\"addr\":\"8.8.8.8\"}"
        )
        .0,
        200
    );
    assert_eq!(
        call(&st, "POST", "/v1/upstreams", "adm", "{\"addr\":\"\"}").0,
        400
    );
    assert_eq!(
        call(
            &st,
            "DELETE",
            "/v1/upstreams",
            "adm",
            "{\"addr\":\"9.9.9.9\"}"
        )
        .0,
        200
    );
    assert_eq!(
        call(&st, "POST", "/v1/upstreams", "ro", "{\"addr\":\"1.1.1.1\"}").0,
        403
    );
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/upstreams",
            "adm",
            "{\"upstream\":\"1.1.1.1\"}"
        )
        .0,
        400
    );
    assert_eq!(call(&st, "POST", "/v1/upstreams", "adm", "1.1.1.1").0, 400);
}

#[test]
fn explain_endpoint() {
    let st = test_state("adm", "ro");
    let (code, body) = call(
        &st,
        "POST",
        "/v1/explain",
        "adm",
        "{\"qname\":\"ads.example\",\"qtype\":\"A\"}",
    );
    assert_eq!(code, 200);
    assert!(body.contains("\"decision\"") && body.contains("\"rcode\""));
}

#[test]
fn health_ready_cluster_endpoints() {
    let st = test_state("adm", "ro");

    assert_eq!(call(&st, "GET", "/healthz", "", "").0, 200);
    assert_eq!(call(&st, "GET", "/readyz", "", "").0, 200);

    let (code, body) = call(&st, "GET", "/v1/cluster/nodes", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"self\"") && body.contains("\"peers\""));

    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/cluster/propose",
            "adm",
            "{\"patch\":{\"prefetch\":true}}"
        )
        .0,
        200
    );
    assert_eq!(
        call(
            &st,
            "POST",
            "/v1/cluster/propose",
            "ro",
            "{\"patch\":{\"prefetch\":true}}"
        )
        .0,
        403
    );
}

#[test]
fn zone_record_endpoints() {
    let st = test_state("adm", "ro");

    let (code, body) = call(
        &st,
        "POST",
        "/v1/zones/api.test/records",
        "adm",
        "www 300 IN A 1.2.3.4",
    );
    assert_eq!(code, 200);
    assert!(body.contains("\"added\""));

    let del = call(
        &st,
        "DELETE",
        "/v1/zones/api.test/records",
        "adm",
        "{\"name\":\"www\",\"type\":\"A\"}",
    );
    assert_eq!(del.0, 200);

    assert_eq!(
        call(&st, "POST", "/v1/zones/api.test/records", "ro", "x").0,
        403
    );
    assert_eq!(
        call(&st, "POST", "/v1/zones/api.test/records", "", "x").0,
        401
    );
    assert_eq!(
        call(&st, "GET", "/v1/zones/api.test/records", "adm", "").0,
        405
    );
    assert_eq!(
        call(
            &st,
            "PUT",
            "/v1/zones/api.test/records",
            "adm",
            "www 300 IN A 1.2.3.4"
        )
        .0,
        405
    );
}

#[test]
fn zone_dnssec_endpoint() {
    let st = test_state("adm", "ro");
    let (code, body) = call(&st, "GET", "/v1/zones/api.test/dnssec", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"signed\""));
    assert!(body.contains("\"origin\":\"api.test\""));

    assert_eq!(call(&st, "GET", "/v1/zones/api.test/dnssec", "", "").0, 401);
    assert_eq!(
        call(&st, "POST", "/v1/zones/api.test/dnssec", "adm", "").0,
        405
    );
}

#[test]
fn filter_report_endpoint() {
    let st = test_state("adm", "ro");
    let (code, body) = call(&st, "GET", "/v1/filter/report", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"rules_total\""));

    assert_eq!(call(&st, "GET", "/v1/filter/report", "", "").0, 401);
    assert_eq!(call(&st, "GET", "/v1/filter/compat", "ro", "").0, 404);
}

#[test]
fn top_rules_endpoint() {
    let st = test_state("adm", "ro");
    let (code, body) = call(&st, "GET", "/v1/filter/top-rules", "ro", "");
    assert_eq!(code, 200);
    assert!(body.contains("\"enabled\""));
    assert_eq!(call(&st, "GET", "/v1/filter/top-rules", "", "").0, 401);
}

#[test]
/// Caught by the Host check, issuance would always fail behind a proxy; other paths must stay
/// blocked for the same Host.
fn acme_challenge_answers_any_host_but_other_paths_do_not() {
    set_acme_http01("hosttoken", "hosttoken.thumb");
    let answer = raw_control_request(
        b"GET /.well-known/acme-challenge/hosttoken HTTP/1.1\r\nHost: a1.example\r\n\r\n",
    );
    clear_acme_http01("hosttoken");
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    assert!(answer.ends_with("hosttoken.thumb"), "{answer}");
    let other = raw_control_request(b"GET /v1/auth HTTP/1.1\r\nHost: a1.example\r\n\r\n");
    assert!(
        other.starts_with("HTTP/1.1 421 Misdirected Request"),
        "{other}"
    );
}

#[test]
fn a_signed_profile_reaches_the_client_byte_for_byte() {
    let st = test_state("adm", "ro");
    let body = "{\"protocol\":\"doh\",\"hostname\":\"signed.example\"}";
    let request = format!(
        "POST /v1/client-setup/apple-profile HTTP/1.1\r\nHost: localhost\r\n\
             Authorization: Bearer adm\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = exchange_bytes(&st, request.as_bytes());
    let head_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("응답 헤더의 끝")
        + 4;
    let head = std::str::from_utf8(&response[..head_end]).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(head.contains("Content-Type: application/x-apple-aspen-config\r\n"));
    assert!(head.contains("Content-Length: 4\r\n"));
    assert_eq!(&response[head_end..], [0x30, 0x80, 0xff, 0x00]);
}
