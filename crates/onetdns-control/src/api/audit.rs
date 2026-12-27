//! The audit log of control requests: who did what, and what was denied.

mod disk;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use onetdns_core::{json, unix_now_ms, MutexExt};

use super::auth::{credential_fingerprint, Auth, Role};
use super::failures::{should_log_repeated_failure, RequestFailures};
use super::openapi::LONGEST_PATH;
use super::route::is_state_changing_request;

fn audit_action(method: &str) -> &'static str {
    match method {
        "POST" => "create_or_run",
        "PUT" => "replace",
        "PATCH" => "update",
        "DELETE" => "delete",
        _ => "read",
    }
}

/// `fallback` when empty.
pub(super) fn audit_identity(value: &str, fallback: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|character| !character.is_control())
        .take(80)
        .collect();
    if cleaned.trim().is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

pub(super) fn bearer_actor(token: &str) -> String {
    credential_fingerprint("token", &[token])
}

/// A name that is not an account may be a password typed into the wrong field, so the log keeps
/// only its keyed fingerprint.
pub(super) fn login_actor(auth: &Auth, name: &str) -> String {
    if name.trim().is_empty() {
        "anonymous".to_string()
    } else if auth.is_account(name) {
        audit_identity(name, "anonymous")
    } else {
        credential_fingerprint("name", &[name])
    }
}

pub(super) fn audit_actor(auth: &Auth, bearer: &str, session: &str) -> String {
    if !bearer.is_empty() {
        return if auth.role_for(bearer).is_some() {
            bearer_actor(bearer)
        } else {
            "anonymous".to_string()
        };
    }
    match auth.session_name(session) {
        Some(name) if !session.is_empty() => audit_identity(&name, "authenticated-user"),
        _ => "anonymous".to_string(),
    }
}

/// The body may hold passwords or tokens, so it is filtered, not logged as is. `id` names what the
/// request acted on: the one its body gives, else the one its answer gives what it created. No
/// endpoint puts a secret in an `id`, even beside one, as an answer with a new token does. A field
/// sent is not a setting changed, since a value can be sent as it was; what a change changed comes
/// from its answer.
fn audit_request_detail(method: &str, path: &str, body: &str, answer: &[u8]) -> String {
    if method == "GET" {
        return String::new();
    }
    let answer = std::str::from_utf8(answer)
        .ok()
        .and_then(|text| json::parse(text).ok());
    let mut parts = body_detail(path, body);
    if is_state_changing_request(method, path) {
        parts.extend(
            answer
                .as_ref()
                .and_then(changed_keys)
                .map(|keys| format!("changed_keys={keys}")),
        );
    }
    if !parts.iter().any(|part| part.starts_with("id=")) {
        parts.extend(
            answer
                .as_ref()
                .and_then(|answer| logged_value(answer.get("id")?))
                .map(|id| format!("id={id}")),
        );
    }
    parts.join(" ")
}

fn body_detail(path: &str, body: &str) -> Vec<String> {
    let mut parts = Vec::new();
    if body.trim().is_empty() {
        return parts;
    }
    if let Ok(json::Json::Obj(fields)) = json::parse(body) {
        let mut keys: Vec<&str> = fields.iter().map(|(key, _)| key.as_str()).collect();
        keys.sort_unstable();
        keys.dedup();
        if !keys.is_empty() {
            parts.push(format!("request_keys={}", keys.join(",")));
        }

        // Values are logged only for these keys; any other may hold a secret.
        const SAFE_TARGETS: [&str; 8] = [
            "name", "id", "service", "kind", "mac", "new_mac", "adapter", "port",
        ];
        for target in SAFE_TARGETS {
            let Some(text) = fields
                .iter()
                .find(|(key, _)| key == target)
                .and_then(|(_, value)| logged_value(value))
            else {
                continue;
            };
            parts.push(format!("{target}={text}"));
        }
    } else {
        parts.push(format!("body_bytes={}", body.len()));
    }
    if path.starts_with("/v1/config") && parts.is_empty() {
        parts.push(format!("body_bytes={}", body.len()));
    }
    parts
}

/// The settings an answer lists as changed; none when it changed none.
fn changed_keys(answer: &json::Json) -> Option<String> {
    let keys: Vec<&str> = answer
        .get("changed")?
        .as_array()?
        .iter()
        .filter_map(json::Json::as_str)
        .collect();
    (!keys.is_empty()).then(|| keys.join(","))
}

/// None unless a scalar.
fn logged_value(value: &json::Json) -> Option<String> {
    let text = match value {
        json::Json::Str(value) => value.clone(),
        json::Json::Num(value) => value.to_string(),
        json::Json::Bool(value) => value.to_string(),
        _ => return None,
    };
    Some(text.chars().take(160).collect())
}

fn role_name(role: Option<Role>) -> &'static str {
    role.map_or("none", Role::as_str)
}

struct AuditEntry {
    ts_ms: u64,
    actor: String,
    /// `None` for a caller that did not authenticate.
    role: Option<Role>,
    method: String,
    action: &'static str,
    path: String,
    peer: String,
    detail: String,
    status: u16,
}

impl AuditEntry {
    fn json(&self) -> String {
        format!(
            "{{\"ts_ms\":{},\"actor\":{},\"role\":{},\"method\":{},\"action\":{},\"path\":{},\"peer\":{},\"detail\":{},\"status\":{}}}",
            self.ts_ms,
            json::escape(&self.actor),
            json::escape(role_name(self.role)),
            json::escape(&self.method),
            json::escape(self.action),
            json::escape(&self.path),
            json::escape(&self.peer),
            json::escape(&self.detail),
            self.status
        )
    }
}

pub(super) struct AuditContext<'a> {
    pub(super) role: Option<Role>,
    pub(super) actor: &'a str,
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    pub(super) peer: &'a str,
    pub(super) status: u16,
}

#[derive(Clone)]
/// Recent audit entries in fixed-size rings. Callers that did not authenticate get a ring of their
/// own, so however many of them fail, they cannot push out who changed what.
pub struct AuditLog {
    rings: Arc<Rings>,
    cap: usize,
}

struct Rings {
    authenticated: Mutex<Ring>,
    unauthenticated: Mutex<Ring>,
    failures: RequestFailures,
}

struct Ring {
    entries: VecDeque<AuditEntry>,
    /// `None` keeps the entries in memory only.
    path: Option<PathBuf>,
    /// Open while this process saves the entries.
    file: Option<disk::AuditFile>,
}

impl Ring {
    fn new(path: Option<PathBuf>) -> Mutex<Self> {
        Mutex::new(Ring {
            entries: VecDeque::new(),
            path,
            file: None,
        })
    }

    fn start_saving(&mut self, cap: usize) {
        if let (Some(path), None) = (&self.path, &self.file) {
            let (entries, file) = disk::AuditFile::open(path, cap);
            (self.entries, self.file) = (entries, Some(file));
        }
    }

    fn push(&mut self, entry: AuditEntry, cap: usize) {
        match (&mut self.file, &self.path) {
            (Some(file), _) => file.append(&entry, cap),
            (None, Some(path)) => onetdns_core::warn!(
                event = "audit.not_saved",
                path = %path.display(),
                actor = %entry.actor,
                role = role_name(entry.role),
                method = %entry.method,
                request = %entry.path,
                peer = %entry.peer,
                status = entry.status,
                "Recorded an audit entry while another process saves the audit log; it is not saved"
            ),
            (None, None) => {}
        }
        if self.entries.len() >= cap {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }
}

impl AuditLog {
    pub fn new(cap: usize) -> Self {
        Self::with(cap, None, None)
    }

    /// Keeps the entries in `dir` from `start_saving` on.
    pub fn in_dir(dir: &Path, cap: usize) -> Self {
        Self::with(
            cap,
            Some(dir.join("audit.jsonl")),
            Some(dir.join("audit-unauthenticated.jsonl")),
        )
    }

    /// Reads the saved entries, then saves each new one until `stop_saving`. Only the process
    /// serving the management API saves, and it reads first, so it goes on from what the process
    /// before it wrote.
    pub fn start_saving(&self) {
        for ring in [&self.rings.authenticated, &self.rings.unauthenticated] {
            ring.lock_recover().start_saving(self.cap);
        }
    }

    /// Closes the files so the process taking over the management API saves from here on.
    pub fn stop_saving(&self) {
        for ring in [&self.rings.authenticated, &self.rings.unauthenticated] {
            ring.lock_recover().file = None;
        }
    }

    fn with(cap: usize, authenticated: Option<PathBuf>, unauthenticated: Option<PathBuf>) -> Self {
        AuditLog {
            rings: Arc::new(Rings {
                authenticated: Ring::new(authenticated),
                unauthenticated: Ring::new(unauthenticated),
                failures: RequestFailures::default(),
            }),
            cap: cap.max(1),
        }
    }

    #[cfg(test)]
    pub(super) fn failures(&self) -> &RequestFailures {
        &self.rings.failures
    }

    pub(super) fn record_actor(
        &self,
        role: Option<Role>,
        actor: &str,
        method: &str,
        path: &str,
        peer: &str,
        status: u16,
    ) {
        self.record_detail(
            AuditContext {
                role,
                actor,
                method,
                path,
                peer,
                status,
            },
            String::new(),
        );
    }

    pub(super) fn record_request_actor(
        &self,
        context: AuditContext<'_>,
        body: &str,
        answer: &[u8],
    ) {
        let detail = audit_request_detail(context.method, context.path, body, answer);
        self.record_detail(context, detail);
    }

    fn record_detail(&self, context: AuditContext<'_>, detail: String) {
        let AuditContext {
            role,
            actor,
            method,
            path,
            peer,
            status,
        } = context;
        let entry = AuditEntry {
            ts_ms: unix_now_ms(),
            actor: actor.to_string(),
            role,
            method: method.to_string(),
            action: audit_action(method),
            path: match role {
                Some(_) => path.to_string(),
                None => path.chars().take(LONGEST_PATH).collect(),
            },
            peer: peer.to_string(),
            detail: detail.clone(),
            status,
        };
        let ring = match role {
            Some(_) => &self.rings.authenticated,
            None => &self.rings.unauthenticated,
        };
        ring.lock_recover().push(entry, self.cap);

        let role = role_name(role);
        // Diagnostic POSTs change nothing. Logging them as changes would add hundreds of lines per
        // investigation and bury the real changes; the audit log above already has them.
        if is_state_changing_request(method, path) || status >= 400 {
            let detail: Option<&str> = (!detail.is_empty()).then_some(detail.as_str());
            if status >= 400 {
                // Failures are logged on the 1st, 2nd, 4th, ... occurrence with the count, so one
                // client retrying a wrong token many times a second does not flood the log.
                let count = self.rings.failures.count(method, path, status);
                if should_log_repeated_failure(count) {
                    match detail {
                        Some(detail) => onetdns_core::warn!(
                            event = "control.request_failed",
                            actor, role, method, path, peer, status, count, detail = %detail,
                            "Management API request failed"
                        ),
                        None => onetdns_core::warn!(
                            event = "control.request_failed",
                            actor,
                            role,
                            method,
                            path,
                            peer,
                            status,
                            count,
                            "Management API request failed"
                        ),
                    }
                }
            } else {
                match detail {
                    Some(detail) => onetdns_core::info!(
                        event = "control.mutation",
                        actor, role, method, path, peer, status, detail = %detail,
                        "Handled a management API change request"
                    ),
                    None => onetdns_core::info!(
                        event = "control.mutation",
                        actor,
                        role,
                        method,
                        path,
                        peer,
                        status,
                        "Handled a management API change request"
                    ),
                }
            }
        }
    }
    pub(super) fn json(&self) -> String {
        let list = |ring: &Mutex<Ring>| {
            let ring = ring.lock_recover();
            let items: Vec<String> = ring.entries.iter().map(AuditEntry::json).collect();
            items.join(",")
        };
        format!(
            "{{\"entries\":[{}],\"unauthenticated\":[{}]}}",
            list(&self.rings.authenticated),
            list(&self.rings.unauthenticated)
        )
    }
}

impl Default for AuditLog {
    fn default() -> Self {
        AuditLog::new(1000)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::testing::{call, test_state, ISSUED_ID, ISSUED_TOKEN};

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
}
