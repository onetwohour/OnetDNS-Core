//! The audit log of control requests: who did what, and what was denied.

mod disk;

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Arc, Mutex};

use onetdns_core::{json, unix_now_ms, MutexExt};

use super::auth::{credential_fingerprint, Auth};
use super::failures::{repeated_failure_count, should_log_repeated_failure};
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

/// The body may hold passwords or tokens, so it is filtered, not logged as is.
fn audit_request_detail(method: &str, path: &str, body: &str) -> String {
    if method == "GET" || body.trim().is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    if let Ok(json::Json::Obj(fields)) = json::parse(body) {
        let mut keys: Vec<&str> = fields.iter().map(|(key, _)| key.as_str()).collect();
        keys.sort_unstable();
        keys.dedup();
        if !keys.is_empty() {
            // A diagnostic body is not a config change; logging it under the same name would make
            // an investigation read like a change.
            let label = if is_state_changing_request(method, path) {
                "changed_keys"
            } else {
                "request_keys"
            };
            parts.push(format!("{label}={}", keys.join(",")));
        }

        // Values are logged only for these keys; any other may hold a secret.
        const SAFE_TARGETS: [&str; 7] = ["name", "id", "service", "kind", "mac", "adapter", "port"];
        for target in SAFE_TARGETS {
            let Some(value) = fields
                .iter()
                .find(|(key, _)| key == target)
                .map(|(_, value)| value)
            else {
                continue;
            };
            let text = match value {
                json::Json::Str(value) => value.clone(),
                json::Json::Num(value) => value.to_string(),
                json::Json::Bool(value) => value.to_string(),
                _ => continue,
            };
            let shortened: String = text.chars().take(160).collect();
            parts.push(format!("{target}={shortened}"));
        }
    } else {
        parts.push(format!("body_bytes={}", body.len()));
    }
    if path.starts_with("/v1/config") && parts.is_empty() {
        parts.push(format!("body_bytes={}", body.len()));
    }
    parts.join(" ")
}

struct AuditEntry {
    ts_ms: u64,
    actor: String,
    role: &'static str,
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
            json::escape(self.role),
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
    pub(super) role: &'static str,
    pub(super) actor: &'a str,
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    pub(super) peer: &'a str,
    pub(super) status: u16,
}

#[derive(Clone)]
/// Recent audit entries in a fixed-size ring buffer.
pub struct AuditLog {
    inner: Arc<Mutex<Ring>>,
    cap: usize,
}

struct Ring {
    entries: VecDeque<AuditEntry>,
    /// `None` keeps the entries in memory only.
    file: Option<disk::AuditFile>,
}

impl AuditLog {
    pub fn new(cap: usize) -> Self {
        Self::with(cap.max(1), VecDeque::new(), None)
    }

    /// Starts from the entries kept at `path` and keeps every new one there too.
    pub fn open(path: &Path, cap: usize) -> Self {
        let cap = cap.max(1);
        let (entries, file) = disk::AuditFile::open(path, cap);
        Self::with(cap, entries, Some(file))
    }

    fn with(cap: usize, entries: VecDeque<AuditEntry>, file: Option<disk::AuditFile>) -> Self {
        AuditLog {
            inner: Arc::new(Mutex::new(Ring { entries, file })),
            cap,
        }
    }
    pub(super) fn record_actor(
        &self,
        role: &'static str,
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

    pub(super) fn record_request_actor(&self, context: AuditContext<'_>, body: &str) {
        let detail = audit_request_detail(context.method, context.path, body);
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
            path: path.to_string(),
            peer: peer.to_string(),
            detail: detail.clone(),
            status,
        };
        let mut ring = self.inner.lock_recover();
        if let Some(file) = &mut ring.file {
            file.append(&entry, self.cap);
        }
        if ring.entries.len() >= self.cap {
            ring.entries.pop_front();
        }
        ring.entries.push_back(entry);
        drop(ring);

        // Diagnostic POSTs change nothing. Logging them as changes would add hundreds of lines per
        // investigation and bury the real changes; the audit log above already has them.
        if is_state_changing_request(method, path) || status >= 400 {
            let detail: Option<&str> = (!detail.is_empty()).then_some(detail.as_str());
            if status >= 400 {
                // Failures are logged on the 1st, 2nd, 4th, ... occurrence with the count, so one
                // client retrying a wrong token many times a second does not flood the log.
                let count = repeated_failure_count(method, path, status);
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
        let ring = self.inner.lock_recover();
        let items: Vec<String> = ring.entries.iter().map(AuditEntry::json).collect();
        format!("{{\"entries\":[{}]}}", items.join(","))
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
    use crate::api::testing::{call, test_state};

    #[test]
    /// Values can hold secrets.
    fn audit_detail_lists_changed_keys_without_secret_values() {
        let detail = audit_request_detail(
            "POST",
            "/v1/config/set",
            r#"{"password":"do-not-log","safe_search":true,"port":53,"url":"https://user:secret@example.test/path?token=hidden"}"#,
        );
        assert!(detail.contains("changed_keys=password,port,safe_search,url"));
        assert!(detail.contains("port=53"));
        assert!(!detail.contains("do-not-log"));
        assert!(!detail.contains("secret"));
        assert!(!detail.contains("hidden"));
        assert!(!detail.contains("example.test"));
    }

    #[test]
    /// Recording a connection test or validation as changed keys would read as a config change.
    fn audit_detail_labels_diagnostic_request_fields_separately() {
        let detail = audit_request_detail("POST", "/v1/upstreams/test", r#"{"addr":"1.1.1.1"}"#);
        assert_eq!(detail, "request_keys=addr");
        let detail = audit_request_detail("POST", "/v1/upstreams", r#"{"addr":"1.1.1.1"}"#);
        assert_eq!(detail, "changed_keys=addr");
    }

    #[test]
    fn audit_detail_reports_non_json_body_size() {
        let detail = audit_request_detail("POST", "/v1/config/apply", "mode = \"public\"");
        assert!(detail.starts_with("body_bytes="));
    }

    #[test]
    fn audit_records_denials() {
        let st = test_state("adm", "ro");
        call(&st, "GET", "/v1/stats", "badtoken", "");
        call(&st, "POST", "/v1/block", "ro", "{\"domain\":\"x\"}");
        let (_, audit) = call(&st, "GET", "/v1/audit", "adm", "");
        assert!(audit.contains("\"status\":401"), "401 기록");
        assert!(audit.contains("\"role\":\"none\""));
        assert!(audit.contains("\"status\":403"), "403 기록");
    }
}
