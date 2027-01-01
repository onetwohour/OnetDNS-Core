mod disk;

use std::collections::VecDeque;
use std::fmt::{self, Display, Formatter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use onetdns_core::memory::Holder;
use onetdns_core::{json, unix_now_ms, MutexExt};

use super::auth::{credential_fingerprint, Auth, Role};
use super::failures::{should_log_repeated_failure, RequestFailures};
use super::openapi::LONGEST_PATH;
use crate::api::request::is_state_changing_request;
use crate::querylog::record::cut;

fn audit_action(method: &str) -> &'static str {
    match method {
        "POST" => "create_or_run",
        "PUT" => "replace",
        "PATCH" => "update",
        "DELETE" => "delete",
        _ => "read",
    }
}

pub(super) fn audit_identity(value: &str, fallback: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|character| !character.is_control())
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

/// It may be a password typed into the wrong field, so only its keyed fingerprint is logged.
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

/// The body may hold secrets, so it is filtered. No endpoint puts a secret in an `id`.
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
        let mut keys: Vec<&str> = fields.iter().map(|(key, _)| &**key).collect();
        keys.sort_unstable();
        keys.dedup();
        if !keys.is_empty() {
            parts.push(format!("request_keys={}", keys.join(",")));
        }

        // Any other key may hold a secret.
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

fn changed_keys(answer: &json::Json) -> Option<String> {
    let keys: Vec<&str> = answer
        .get("changed")?
        .as_array()?
        .iter()
        .filter_map(json::Json::as_str)
        .collect();
    (!keys.is_empty()).then(|| keys.join(","))
}

fn logged_value(value: &json::Json) -> Option<String> {
    match value {
        json::Json::Str(value) => Some(value.to_string()),
        json::Json::Num(value) => Some(value.to_string()),
        json::Json::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn role_name(role: Option<Role>) -> &'static str {
    role.map_or("none", Role::as_str)
}

struct AuditEntry {
    ts_ms: u64,
    actor: String,
    role: Option<Role>,
    method: String,
    action: &'static str,
    path: String,
    peer: String,
    detail: String,
    status: u16,
}

impl Display for AuditEntry {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        write!(
            out,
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
/// Callers without credentials get a ring of their own, so they cannot push out changes.
pub struct AuditLog {
    rings: Arc<Rings>,
    cap: usize,
    text: usize,
}

struct Rings {
    authenticated: Mutex<Ring>,
    unauthenticated: Mutex<Ring>,
    failures: RequestFailures,
}

struct Ring {
    entries: VecDeque<AuditEntry>,
    path: Option<PathBuf>,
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

    pub fn in_dir(dir: &Path, cap: usize) -> Self {
        Self::with(
            cap,
            Some(dir.join("audit.jsonl")),
            Some(dir.join("audit-unauthenticated.jsonl")),
        )
    }

    /// Only the process serving the API saves, and it first reads what the last one wrote.
    pub fn start_saving(&self) {
        for ring in [&self.rings.authenticated, &self.rings.unauthenticated] {
            ring.lock_recover().start_saving(self.cap);
        }
    }

    pub fn stop_saving(&self) {
        for ring in [&self.rings.authenticated, &self.rings.unauthenticated] {
            ring.lock_recover().file = None;
        }
    }

    fn with(cap: usize, authenticated: Option<PathBuf>, unauthenticated: Option<PathBuf>) -> Self {
        let cap = cap.max(1);
        AuditLog {
            rings: Arc::new(Rings {
                authenticated: Ring::new(authenticated),
                unauthenticated: Ring::new(unauthenticated),
                failures: RequestFailures::default(),
            }),
            cap,
            text: Holder::ControlRequests.bytes() / cap,
        }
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
        let text = role.map_or(LONGEST_PATH, |_| self.text);
        let path = cut(path, text);
        let detail = cut(&detail, text - path.len());
        let entry = AuditEntry {
            ts_ms: unix_now_ms(),
            actor: actor.to_string(),
            role,
            method: method.to_string(),
            action: audit_action(method),
            path: path.to_string(),
            peer: peer.to_string(),
            detail: detail.to_string(),
            status,
        };
        let ring = match role {
            Some(_) => &self.rings.authenticated,
            None => &self.rings.unauthenticated,
        };
        ring.lock_recover().push(entry, self.cap);

        let role = role_name(role);
        // Diagnostic POSTs change nothing and would bury the real changes.
        if is_state_changing_request(method, path) || status >= 400 {
            let detail = (!detail.is_empty()).then_some(detail);
            if status >= 400 {
                // At powers of two, so a client retrying a wrong token does not flood the log.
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
    pub(super) fn write_json(&self, out: &mut dyn Write) -> fmt::Result {
        let Rings {
            authenticated,
            unauthenticated,
            ..
        } = &*self.rings;
        for (name, ring) in [
            ("{\"entries\":", authenticated),
            (",\"unauthenticated\":", unauthenticated),
        ] {
            let ring = ring.lock_recover();
            let entries = json::array(&ring.entries, |entry, out| entry.fmt(out));
            write!(out, "{name}{entries}")?;
        }
        out.write_char('}')
    }
}

impl Default for AuditLog {
    fn default() -> Self {
        AuditLog::new(1000)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/api/audit.rs"]
mod tests;
