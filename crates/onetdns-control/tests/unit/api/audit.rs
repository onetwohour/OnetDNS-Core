use super::*;
use crate::api::testing::{call, test_state, ISSUED_ID, ISSUED_TOKEN};

impl AuditLog {
    pub(in crate::api) fn failures(&self) -> &RequestFailures {
        &self.rings.failures
    }
}

#[test]
fn a_failed_login_keeps_only_the_fingerprint_of_a_name_that_is_not_an_account() {
    let auth = Auth::new(vec![], vec![]).with_users(vec![crate::api::auth::UserCred {
        name: "alice".into(),
        hash: "unused".into(),
        role: Role::Admin,
    }]);
    assert_eq!(login_actor(&auth, "alice"), "alice");
    assert_eq!(login_actor(&auth, " "), "anonymous");
    let typed = "correct horse battery staple";
    let actor = login_actor(&auth, typed);
    assert!(
        actor.starts_with("name-") && !actor.contains("horse"),
        "{actor}"
    );
    assert_eq!(
        actor,
        login_actor(&auth, typed),
        "같은 이름은 같은 지문으로 묶여야 합니다"
    );
}

#[test]
/// Values can hold secrets.
fn audit_detail_lists_request_keys_without_secret_values() {
    let detail = audit_request_detail(
        "POST",
        "/v1/config/set",
        r#"{"password":"do-not-log","safe_search":true,"port":53,"url":"https://user:secret@example.test/path?token=hidden"}"#,
        b"",
    );
    assert!(detail.contains("request_keys=password,port,safe_search,url"));
    assert!(detail.contains("port=53"));
    assert!(!detail.contains("do-not-log"));
    assert!(!detail.contains("secret"));
    assert!(!detail.contains("hidden"));
    assert!(!detail.contains("example.test"));
}

#[test]
/// A field sent is not a setting changed: a value sent as it was changes nothing, and a
/// connection test or a preview changes nothing whatever its answer lists.
fn audit_detail_tells_the_fields_sent_from_the_settings_changed() {
    let body = r#"{"addr":"1.1.1.1"}"#;
    let changed = br#"{"added":"1.1.1.1","mode":"hot_reload","changed":["upstreams"]}"#;
    let detail = audit_request_detail("POST", "/v1/upstreams", body, changed);
    assert_eq!(detail, "request_keys=addr changed_keys=upstreams");
    let same = br#"{"applied":true,"mode":"no_change","changed":[]}"#;
    let detail = audit_request_detail("POST", "/v1/config/set", r#"{"cache_size":4096}"#, same);
    assert_eq!(detail, "request_keys=cache_size");
    let detail = audit_request_detail("POST", "/v1/upstreams/test", body, changed);
    assert_eq!(detail, "request_keys=addr");
    let preview = br#"{"added":[],"removed":[],"changed":["cache_size"]}"#;
    let detail = audit_request_detail(
        "POST",
        "/v1/config/set/diff",
        r#"{"cache_size":1}"#,
        preview,
    );
    assert_eq!(detail, "request_keys=cache_size");
    let password = br#"{"changed":true,"mode":"hot_reload"}"#;
    let detail = audit_request_detail("POST", "/v1/password", "{}", password);
    assert!(!detail.contains("changed_keys"), "{detail}");
}

#[test]
fn audit_detail_reports_non_json_body_size() {
    let detail = audit_request_detail("POST", "/v1/config/apply", "mode = \"public\"", b"");
    assert!(detail.starts_with("body_bytes="));
}

#[test]
/// An answer that carries a new token names it by an `id` beside it.
fn audit_detail_names_what_a_change_created_by_its_id_and_never_by_its_secret() {
    let st = test_state("adm", "ro");
    call(
        &st,
        "POST",
        "/v1/clients/tokens",
        "adm",
        r#"{"name":"kid"}"#,
    );
    let (_, audit) = call(&st, "GET", "/v1/audit", "adm", "");
    assert!(
        audit.contains(&format!("request_keys=name name=kid id={ISSUED_ID}")),
        "{audit}"
    );
    assert!(!audit.contains(ISSUED_TOKEN), "{audit}");

    call(
        &st,
        "PATCH",
        "/v1/clients",
        "adm",
        r#"{"name":"kid","mac":"da:a1:19:00:00:01","new_mac":"06:a1:19:00:00:02"}"#,
    );
    let (_, audit) = call(&st, "GET", "/v1/audit", "adm", "");
    assert!(
        audit.contains("mac=da:a1:19:00:00:01 new_mac=06:a1:19:00:00:02"),
        "어느 주소를 어느 주소로 바꿨는지 남아야 합니다: {audit}"
    );

    let named = r#"{"id":"token-1"}"#;
    assert_eq!(
        audit_request_detail("DELETE", "/v1/tokens", named, br#"{"id":"token-2"}"#),
        "request_keys=id id=token-1",
        "요청이 가리킨 id 가 응답의 id 보다 앞서야 합니다"
    );
    let profile = audit_request_detail(
        "POST",
        "/v1/client-setup/apple-profile",
        r#"{"protocol":"doh"}"#,
        &[0x30, 0x82, 0x01],
    );
    assert_eq!(profile, "request_keys=protocol");
}

fn shown(log: &AuditLog, list: &str) -> Vec<(String, u64)> {
    let shown = json::parse(&log.json()).unwrap();
    let entries = shown.get(list).and_then(json::Json::as_array).unwrap();
    entries
        .iter()
        .map(|entry| {
            let path = entry.get("path").and_then(json::Json::as_str).unwrap();
            (
                path.to_string(),
                entry.get("status").unwrap().as_u64().unwrap(),
            )
        })
        .collect()
}

#[test]
fn audit_records_denials() {
    let st = test_state("adm", "ro");
    call(&st, "GET", "/v1/stats", "badtoken", "");
    call(&st, "POST", "/v1/block", "ro", "{\"domain\":\"x\"}");
    assert_eq!(shown(&st.audit, "entries"), [("/v1/block".into(), 403)]);
    assert_eq!(
        shown(&st.audit, "unauthenticated"),
        [("/v1/stats".into(), 401)]
    );
    let (_, audit) = call(&st, "GET", "/v1/audit", "adm", "");
    assert!(audit.contains("\"role\":\"none\""), "{audit}");
}

#[test]
/// Anyone can fail to authenticate as often as they like; the record of who changed what
/// must outlast them.
fn failed_authentication_does_not_push_out_who_changed_what() {
    let log = AuditLog::new(2);
    let record = |role, path: &str, status| {
        log.record_actor(role, "operator", "POST", path, "192.0.2.1", status);
    };
    record(Some(Role::Admin), "/v1/block", 200);
    for _ in 0..3 {
        record(None, "/v1/allow", 401);
    }
    assert_eq!(shown(&log, "entries"), [("/v1/block".into(), 200)]);
    assert_eq!(shown(&log, "unauthenticated").len(), 2);
}

#[test]
fn a_ring_of_the_longest_entries_holds_no_more_than_requests_may() {
    let mut log = AuditLog::new(4);
    assert_eq!(log.text, Holder::ControlRequests.bytes() / 4);
    log.text = 40;
    let record = |body: &str| {
        let context = AuditContext {
            role: Some(Role::ReadOnly),
            actor: "bob",
            method: "POST",
            path: "/v1/explain",
            peer: "192.0.2.1",
            status: 200,
        };
        log.record_request_actor(context, body, b"");
        let shown = json::parse(&log.json()).unwrap();
        let entries = shown.get("entries").and_then(json::Json::as_array).unwrap();
        let detail = entries.last().unwrap().get("detail").unwrap();
        detail.as_str().unwrap().to_string()
    };
    assert_eq!(record(r#"{"name":"kid"}"#), "request_keys=name name=kid");
    let cut = record(&format!(r#"{{"{}":1}}"#, "가".repeat(100)));
    assert_eq!(cut, format!("request_keys={}", "가".repeat(5)));
}

#[test]
fn a_path_tried_without_credentials_is_kept_only_as_long_as_a_route() {
    let log = AuditLog::new(2);
    let long = format!("/v1/{}", "a".repeat(8000));
    log.record_actor(None, "anonymous", "GET", &long, "192.0.2.1", 401);
    log.record_actor(
        Some(Role::Admin),
        "operator",
        "GET",
        &long,
        "192.0.2.1",
        404,
    );
    assert_eq!(shown(&log, "unauthenticated")[0].0, long[..LONGEST_PATH]);
    assert_eq!(shown(&log, "entries")[0].0, long);
}
