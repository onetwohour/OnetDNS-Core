//! Sends a request to its endpoint once the caller may use it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use onetdns_core::{json, MutexExt};

use super::audit::{audit_actor, bearer_actor, AuditContext};
use super::caller::Caller;
use super::controls::{ChangeError, ListCounts};
use super::login::{auth_status_body, refusal_answer};
use super::openapi::{openapi_json, unlisted_field};
use super::stats::{
    metrics_only_json, metrics_text, recent_json, stats_history_json, stats_json, top_json,
};
use super::{ApiResponse, AppState};
use crate::metrics::GraphRange;

/// Pending ACME HTTP-01 challenge responses by token.
static ACME_HTTP01: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

/// Serializes state-changing requests.
static CONTROL_MUTATION_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// A handler exempt from the request-level lock takes this around its own save.
pub fn control_mutation_lock() -> &'static Mutex<()> {
    CONTROL_MUTATION_LOCK.get_or_init(|| Mutex::new(()))
}

/// Some POSTs, such as validation and dry runs, change nothing, so they do not wait for changes.
pub(super) fn is_state_changing_request(method: &str, path: &str) -> bool {
    match method {
        "PUT" | "PATCH" | "DELETE" => true,
        "POST" => !matches!(
            path,
            "/v1/config/validate"
                | "/v1/config/diff"
                | "/v1/config/set/diff"
                | "/v1/explain"
                | "/v1/resolve"
                | "/v1/policies/simulate"
                | "/v1/tls/validate"
                | "/v1/tls/revocation-check"
                | "/v1/client-setup/stamps"
                | "/v1/client-setup/apple-profile"
                | "/v1/upstreams/test"
        ),
        _ => false,
    }
}

/// Requests not locked here also skip cluster consensus. Cluster proposals are exempt because
/// consensus orders them itself, and locking would make proposals block each other. Self-update
/// is exempt: it changes no config and only starts a job on this node, and the updater runs
/// those one at a time. Adding a blocklist is exempt so its download does not block every other
/// change; the handler locks and routes through the cluster around the save itself. Refreshing
/// one list changes no config either, and only one job at a time may fetch a list.
fn requires_control_mutation_lock(method: &str, path: &str) -> bool {
    is_state_changing_request(method, path)
        && path != "/v1/cluster/propose"
        && !path.starts_with("/v1/system/update/")
        && !(method == "POST"
            && matches!(
                path,
                "/v1/filter/subscriptions" | "/v1/filter/subscriptions/refresh"
            ))
}

fn acme_http01() -> &'static Mutex<HashMap<String, String>> {
    ACME_HTTP01.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn set_acme_http01(token: &str, key_authorization: &str) {
    acme_http01()
        .lock_recover()
        .insert(token.to_string(), key_authorization.to_string());
}

pub fn clear_acme_http01(token: &str) {
    acme_http01().lock_recover().remove(token);
}

#[cfg(feature = "dashboard")]
const JAVASCRIPT: &str = "application/javascript; charset=utf-8";

/// The dashboard's logic as one script. base.js comes first, since the others extend its classes.
#[cfg(feature = "dashboard")]
const APP: &str = concat!(
    include_str!("../../dashboard/app/base.js"),
    include_str!("../../dashboard/app/validate.js"),
    include_str!("../../dashboard/app/language.js"),
    include_str!("../../dashboard/app/overlays.js"),
    include_str!("../../dashboard/app/toasts.js"),
    include_str!("../../dashboard/app/api.js"),
    include_str!("../../dashboard/app/session.js"),
    include_str!("../../dashboard/app/stream.js"),
    include_str!("../../dashboard/app/config.js"),
    include_str!("../../dashboard/app/rules.js"),
    include_str!("../../dashboard/app/updates.js"),
    include_str!("../../dashboard/app/detail.js"),
    include_str!("../../dashboard/app/views/dashboard.js"),
    include_str!("../../dashboard/app/views/querylog.js"),
    include_str!("../../dashboard/app/views/lists.js"),
    include_str!("../../dashboard/app/views/services.js"),
    include_str!("../../dashboard/app/views/clients.js"),
    include_str!("../../dashboard/app/views/upstreams.js"),
    include_str!("../../dashboard/app/views/encryption.js"),
    include_str!("../../dashboard/app/views/zones.js"),
    include_str!("../../dashboard/app/views/dhcp.js"),
    include_str!("../../dashboard/app/views/explain.js"),
    include_str!("../../dashboard/app/views/cluster.js"),
    include_str!("../../dashboard/app/views/operations.js"),
    include_str!("../../dashboard/app/views/settings.js"),
    include_str!("../../dashboard/app/views/account.js"),
    include_str!("../../dashboard/app/views/tokens.js"),
    include_str!("../../dashboard/app/component.js"),
);

/// Served before authentication: the dashboard page and every file it loads, since the login
/// screen is part of the page, and the tab icon. Browsers request the icon on their own, and a 401
/// would make admins read their own browser's requests as break-in attempts.
#[cfg(feature = "dashboard")]
const PAGE_FILES: &[(&str, &str, &[u8])] = &[
    (
        "/",
        "text/html; charset=utf-8",
        include_bytes!("../../dashboard/index.html"),
    ),
    ("/app.js", JAVASCRIPT, APP.as_bytes()),
    (
        "/i18n/en.js",
        JAVASCRIPT,
        include_bytes!("../../dashboard/i18n/en.js"),
    ),
    (
        "/i18n/ja.js",
        JAVASCRIPT,
        include_bytes!("../../dashboard/i18n/ja.js"),
    ),
    (
        "/i18n/ko.js",
        JAVASCRIPT,
        include_bytes!("../../dashboard/i18n/ko.js"),
    ),
    (
        "/i18n/zh.js",
        JAVASCRIPT,
        include_bytes!("../../dashboard/i18n/zh.js"),
    ),
    (
        "/react.js",
        JAVASCRIPT,
        include_bytes!("../../dashboard/react.js"),
    ),
    (
        "/react-dom.js",
        JAVASCRIPT,
        include_bytes!("../../dashboard/react-dom.js"),
    ),
    (
        "/support.js",
        JAVASCRIPT,
        include_bytes!("../../dashboard/support.js"),
    ),
    (
        "/favicon.ico",
        "image/svg+xml",
        include_bytes!("../../dashboard/favicon.svg"),
    ),
];
#[cfg(not(feature = "dashboard"))]
const PAGE_FILES: &[(&str, &str, &[u8])] = &[
    (
        "/",
        "text/plain",
        b"OnetDNS management API is running. The web dashboard is disabled.",
    ),
    (
        "/favicon.ico",
        "image/svg+xml",
        include_bytes!("../../dashboard/favicon.svg"),
    ),
];

/// Public answers first, then authentication and the read-only filter, then the endpoint groups
/// map each path to its callback. A new path must also go into the OpenAPI document; a test
/// enforces they match.
pub(super) fn route(
    method: &str,
    target: &str,
    auth: &str,
    session: &str,
    body: &str,
    caller: &Caller,
    st: &AppState,
) -> Answer {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if let Some((status, ctype, body)) = public_route(method, path, auth, session, caller, st) {
        return Answer::bytes(status, ctype, body);
    }
    let peer_s = caller.label();
    let token = auth.strip_prefix("Bearer ").unwrap_or("");
    let role = st.auth.resolve(token, session);
    let actor = audit_actor(&st.auth, token, session);
    let Some(role) = role else {
        st.audit
            .record_actor(None, &actor, method, path, &peer_s, 401);
        return Answer::bytes(
            "401 Unauthorized",
            "text/plain",
            "Authentication required".as_bytes(),
        );
    };

    if !role.allows(method, path) {
        st.audit
            .record_actor(Some(role), &actor, method, path, &peer_s, 403);
        return Answer::bytes(
            "403 Forbidden",
            "text/plain",
            "Read-only access cannot perform this action".as_bytes(),
        );
    }

    if is_state_changing_request(method, path)
        && !st.readiness.load(std::sync::atomic::Ordering::Acquire)
    {
        st.audit
            .record_actor(Some(role), &actor, method, path, &peer_s, 503);
        return Answer::bytes(
            "503 Service Unavailable",
            "text/plain",
            "DNS service settings are being applied. Try again when they are ready".as_bytes(),
        );
    }

    let _mutation_guard = requires_control_mutation_lock(method, path)
        .then(|| control_mutation_lock().lock_recover());
    let out = respond(&Request {
        method,
        path,
        query,
        session,
        body,
        caller,
        st,
    });

    let code = status_code(out.status);
    if method != "GET" || code >= 400 {
        st.audit.record_request_actor(
            AuditContext {
                role: Some(role),
                actor: &actor,
                method,
                path,
                peer: &peer_s,
                status: code,
            },
            body,
            &out.body,
        );
    }
    out
}

/// What anyone may ask for: the dashboard's files, ACME challenges, health, the API description,
/// and whether the caller is signed in.
fn public_route(
    method: &str,
    path: &str,
    auth: &str,
    session: &str,
    caller: &Caller,
    st: &AppState,
) -> Option<(&'static str, &'static str, Cow<'static, [u8]>)> {
    if method == "GET" {
        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
            let key = acme_http01().lock_recover().get(token).cloned();
            let (status, kind, text) =
                key.map_or_else(not_found, |key| ("200 OK", "text/plain", key));
            return Some((status, kind, text.into_bytes().into()));
        }
        if let Some(&(_, kind, body)) = PAGE_FILES.iter().find(|&&(at, ..)| at == path) {
            return Some(("200 OK", kind, body.into()));
        }
    }
    let fixed = |status, kind, text: &'static str| Some((status, kind, text.as_bytes().into()));
    match (method, path) {
        ("GET", "/healthz") => fixed("200 OK", "text/plain", "ok"),
        ("GET", "/readyz") if st.readiness.load(std::sync::atomic::Ordering::Acquire) => {
            fixed("200 OK", "text/plain", "ready")
        }
        ("GET", "/readyz") => fixed("503 Service Unavailable", "text/plain", "not ready"),
        ("GET", "/openapi.json") => fixed("200 OK", "application/json", openapi_json()),
        ("GET", "/v1/auth") => {
            let token = auth.strip_prefix("Bearer ").unwrap_or("");
            let body = match st.auth.resolve(token, session) {
                Some(role) => {
                    let user = st
                        .auth
                        .session_name(session)
                        .unwrap_or_else(|| bearer_actor(token));
                    auth_status_body(st, caller, true, role.as_str(), &user)
                }
                None => auth_status_body(st, caller, false, "none", ""),
            };
            Some(("200 OK", "application/json", body.into_bytes().into()))
        }
        _ => None,
    }
}

/// A request already authenticated and authorized, as the endpoints see it.
struct Request<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    session: &'a str,
    body: &'a str,
    caller: &'a Caller,
    st: &'a AppState,
}

/// What `route` sends back. A body built into the binary is sent from where it is.
pub(super) struct Answer {
    pub(super) status: &'static str,
    pub(super) ctype: &'static str,
    pub(super) body: Cow<'static, [u8]>,
    /// The `ETag` of the config file the body shows.
    pub(super) etag: Option<String>,
}

impl Answer {
    fn bytes(
        status: &'static str,
        ctype: &'static str,
        body: impl Into<Cow<'static, [u8]>>,
    ) -> Self {
        Self {
            status,
            ctype,
            body: body.into(),
            etag: None,
        }
    }
}

impl From<ApiResponse> for Answer {
    fn from((status, ctype, text): ApiResponse) -> Self {
        Self::bytes(status, ctype, text.into_bytes())
    }
}

/// Runs with the change lock held when the request takes it.
fn respond(r: &Request) -> Answer {
    if let Some(refusal) = refuse_precondition(r) {
        return refusal.into();
    }
    if let Some(refusal) = refuse_unlisted_field(r.method, r.path, r.body) {
        return refusal.into();
    }
    let controls = &r.st.controls;
    match (r.method, r.path) {
        // A signed profile is DER, the one body that is not text.
        ("POST", "/v1/client-setup/apple-profile") => {
            match (controls.client_apple_profile)(r.body) {
                Ok(profile) => Answer::bytes("200 OK", "application/x-apple-aspen-config", profile),
                Err(error) => result_resp(Err(error)).into(),
            }
        }
        // The tag must come from the text the values were read from.
        ("GET", "/v1/config") => {
            let saved = (controls.config_desired)();
            Answer {
                etag: saved.etag,
                ..Answer::from(ok_json(saved.json))
            }
        }
        _ if requires_control_mutation_lock(r.method, r.path) => {
            (controls.cluster_write)(r.method, r.path, r.body, &mut || route_dispatch(r)).into()
        }
        _ => route_dispatch(r).into(),
    }
}

/// A change whose `If-Match` names another state of the config file gets 412. The tags are compared
/// under the change lock, so no other change made through this API lands between the comparison
/// and the change. A change that saves outside that lock cannot be made conditional.
fn refuse_precondition(r: &Request) -> Option<ApiResponse> {
    let condition = r.caller.if_match.as_ref()?;
    if !is_state_changing_request(r.method, r.path) {
        return None;
    }
    if !requires_control_mutation_lock(r.method, r.path) {
        return Some(json_error(
            "400 Bad Request",
            "This request does not take If-Match",
        ));
    }
    (!condition.holds((r.st.controls.config_etag)().as_deref())).then(|| {
        json_error(
            "412 Precondition Failed",
            "The configuration file changed after it was read. Read it again and repeat the change",
        )
    })
}

/// The caller writes the audit record, since cluster consensus can turn the result into a failure
/// and the record must show the final response.
fn route_dispatch(r: &Request) -> ApiResponse {
    monitoring_route(r)
        .or_else(|| settings_route(r))
        .or_else(|| filtering_route(r))
        .or_else(|| resolution_route(r))
        .or_else(|| system_route(r))
        .unwrap_or_else(not_found)
}

/// Statistics, the query log, the audit log, jobs, and what is listening.
fn monitoring_route(r: &Request) -> Option<ApiResponse> {
    let st = r.st;
    if r.method == "GET" {
        if let Some(range) = r.path.strip_prefix("/v1/stats/history/") {
            return Some(stats_history(range, st));
        }
        if let Some(id) = r
            .path
            .strip_prefix("/v1/jobs/")
            .filter(|id| !id.is_empty() && *id != "refresh")
        {
            return Some(job(id, st));
        }
    }
    Some(match (r.method, r.path) {
        ("GET", "/v1/stats") => ok_json(stats_json(st)),
        ("GET", "/v1/metrics") => ok_json(metrics_only_json(st)),
        ("GET", "/metrics") => ("200 OK", "text/plain; version=0.0.4", metrics_text(st)),
        ("GET", "/v1/queries") => ok_json(recent_json(st)),
        ("GET", "/v1/querylog/search") => match crate::querylog::LogQuery::from_params(r.query) {
            Ok((search, limit)) => ok_json(st.stats.search_json(&search, limit)),
            Err(error) => json_error("400 Bad Request", &error),
        },
        ("POST", "/v1/querylog/clear") => match st.stats.clear_queries() {
            Ok(before) => ok_json(format!("{{\"cleared\":true,\"before\":{before}}}")),
            Err(error) => (
                "500 Internal Server Error",
                "application/json",
                format!(
                    "{{\"cleared\":false,\"error\":{}}}",
                    json::escape(&error.to_string())
                ),
            ),
        },
        ("GET", "/v1/top") => ok_json(top_json(st)),
        ("GET", "/v1/audit") => ok_json(st.audit.json()),
        ("GET", "/v1/plugins") => ok_json((st.controls.plugins_metrics)()),
        ("GET", "/v1/listeners") => ok_json((st.controls.listeners_status)()),
        ("GET", "/v1/jobs") => ok_json((st.controls.jobs_list)()),
        ("POST", "/v1/jobs/refresh") => (st.controls.job_refresh)(),
        _ => return None,
    })
}

/// `GET /v1/stats/history/{range}`, for the ranges the dashboard offers.
fn stats_history(range: &str, st: &AppState) -> ApiResponse {
    match range.parse().ok().and_then(GraphRange::of) {
        Some(range) => ok_json(stats_history_json(st, range)),
        None => json_error("400 Bad Request", "Unsupported stats range"),
    }
}

/// `GET /v1/jobs/{id}`.
fn job(id: &str, st: &AppState) -> ApiResponse {
    match id.parse::<u64>() {
        Ok(id) => lookup_resp((st.controls.job_get)(id)),
        Err(_) => json_error("400 Bad Request", "Invalid job ID"),
    }
}

/// The config and its backups, access tokens and passwords, and TLS.
fn settings_route(r: &Request) -> Option<ApiResponse> {
    let (controls, body) = (&r.st.controls, r.body);
    Some(match (r.method, r.path) {
        ("GET", "/v1/config/effective") => ok_json((controls.config_effective)()),
        ("GET", "/v1/config/status") => ok_json((controls.config_status)()),
        ("GET", "/v1/config/schema") => ok_json((controls.config_schema)()),
        ("POST", "/v1/config/validate") => match (controls.config_validate)(body) {
            Ok(()) => ok_json("{\"valid\":true}".to_string()),
            Err(error) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"valid\":false,\"error\":{}}}", json::escape(&error)),
            ),
        },
        ("POST", "/v1/config/diff") => result_resp((controls.config_diff)(body)),
        ("POST", "/v1/config/apply") => result_resp((controls.config_apply)(body)),
        ("POST", "/v1/config/set") => {
            result_resp((controls.config_set)(body, r.caller.filter_apply))
        }
        ("POST", "/v1/config/set/diff") => result_resp((controls.config_set_diff)(body)),
        ("POST", "/v1/config/reload") => result_resp((controls.config_reload)()),
        ("POST", "/v1/config/rollback") => conflict_resp((controls.config_rollback)()),
        ("GET", "/v1/backup") => ok_json((controls.export)()),
        ("POST", "/v1/restore") => counts_resp((controls.import)(body)),
        ("GET", "/v1/tokens") => ok_json((controls.tokens_list)()),
        ("POST", "/v1/tokens") => result_resp((controls.token_add)(body)),
        ("DELETE", "/v1/tokens") => lookup_resp((controls.token_delete)(body)),
        ("POST", "/v1/password") => change_password(r),
        ("GET", "/v1/tls") => ok_json((controls.tls_status)()),
        ("POST", "/v1/tls/validate") => result_resp((controls.tls_validate)()),
        ("POST", "/v1/tls/configure") => result_resp((controls.tls_configure)(body)),
        ("POST", "/v1/tls/revocation-check") => result_resp((controls.tls_revocation_check)(body)),
        ("POST", "/v1/acme/issue") => result_resp((controls.acme_issue)(body)),
        ("POST", "/v1/client-setup/stamps") => result_resp((controls.client_stamps)(body)),
        _ => return None,
    })
}

/// `POST /v1/password`: the signed-in user's own password, once the current one passes the checks
/// a sign-in does.
fn change_password(r: &Request) -> ApiResponse {
    let auth = &r.st.auth;
    let Some(name) = auth.session_name(r.session) else {
        return json_error(
            "400 Bad Request",
            "Sign in with a user account to change the password",
        );
    };
    let current = body_str(r.body, "current_password");
    let next = body_str(r.body, "new_password");
    if let Err(error) = crate::password::check_new_password(&next) {
        return json_error("400 Bad Request", &error.to_string());
    }
    if let Err(refusal) = auth.check_password(&r.caller.login_source(), &name, &current) {
        let (status, _, body) = refusal_answer(&refusal).unwrap_or((
            "403 Forbidden",
            None,
            "{\"error\":\"Current password is incorrect\"}".to_string(),
        ));
        return (status, "application/json", body);
    }
    let hash = match crate::password::hash_password(&next) {
        Ok(hash) => hash,
        Err(error) => {
            let status = match error {
                crate::password::PasswordError::Busy => "503 Service Unavailable",
                _ => "400 Bad Request",
            };
            return json_error(status, &error.to_string());
        }
    };
    match (r.st.controls.password_change)(&name, &hash) {
        Ok(saved) => {
            if !auth.update_user_hash(&name, hash) {
                return json_error(
                    "409 Conflict",
                    "The user account was deleted while changing the password",
                );
            }
            auth.revoke_user_sessions(&name);
            ok_json(saved)
        }
        Err(error) => json_error("400 Bad Request", &error),
    }
}

/// Lists, rules, subscriptions, clients, services, and what filtering would answer.
fn filtering_route(r: &Request) -> Option<ApiResponse> {
    let (controls, body) = (&r.st.controls, r.body);
    let apply = r.caller.filter_apply;
    Some(match (r.method, r.path) {
        ("POST", "/v1/reload") => counts_resp((controls.reload)()),
        ("POST", "/v1/block") => counts_resp((controls.block_add)(&body_str(body, "domain"))),
        ("POST", "/v1/allow") => counts_resp((controls.allow_add)(&body_str(body, "domain"))),
        ("GET", "/v1/filter/report") => ok_json((controls.filter_report)()),
        ("GET", "/v1/filter/top-rules") => ok_json((controls.filter_top_rules)()),
        ("GET", "/v1/filter/sources") => ok_json((controls.filter_sources)()),
        ("GET", "/v1/filter/apply") => ok_json((controls.filter_apply_status)()),
        ("GET", "/v1/filter/rules") => ok_json((controls.filter_rules_list)()),
        ("POST", "/v1/filter/rules") => {
            result_resp((controls.filter_rule_mutate)(body, true, apply))
        }
        ("DELETE", "/v1/filter/rules") => {
            result_resp((controls.filter_rule_mutate)(body, false, apply))
        }
        ("GET", "/v1/filter/subscriptions") => ok_json((controls.subscriptions_list)()),
        ("POST", "/v1/filter/subscriptions") => (controls.subscription_add)(body),
        ("PATCH", "/v1/filter/subscriptions") => {
            result_resp((controls.subscription_update)(body, apply))
        }
        ("DELETE", "/v1/filter/subscriptions") => lookup_resp((controls.subscription_remove)(
            &body_str(body, "url"),
            apply,
        )),
        ("POST", "/v1/filter/subscriptions/refresh") => {
            (controls.subscription_refresh)(body, apply)
        }
        ("GET", "/v1/rewrites") => ok_json((controls.rewrites_list)()),
        ("POST", "/v1/rewrites") => result_resp((controls.rewrite_add)(body, apply)),
        ("DELETE", "/v1/rewrites") => lookup_resp((controls.rewrite_delete)(body, apply)),
        ("GET", "/v1/clients") => ok_json((controls.clients_list)()),
        ("POST", "/v1/clients") => result_resp((controls.client_add)(body, apply)),
        ("PATCH", "/v1/clients") => result_resp((controls.client_update)(body, apply)),
        ("DELETE", "/v1/clients") => {
            result_resp((controls.client_remove)(&body_str(body, "name"), apply))
        }
        ("POST", "/v1/clients/tokens") => result_resp((controls.client_token_issue)(
            &body_str(body, "name"),
            apply,
        )),
        ("DELETE", "/v1/clients/tokens") => {
            lookup_resp((controls.client_token_revoke)(&body_str(body, "id"), apply))
        }
        ("GET", "/v1/services") => ok_json((controls.services_catalog)()),
        ("POST", "/v1/services") => counts_resp((controls.service_set)(
            &body_str(body, "service"),
            body_bool(body, "enable"),
            apply,
        )),
        ("POST", "/v1/safesearch") => {
            let enable = body_bool(body, "enable");
            match (controls.safesearch_set)(enable) {
                Ok(()) => ok_json(format!("{{\"safe_search\":{enable}}}")),
                Err(error) => json_error("400 Bad Request", &error),
            }
        }
        ("GET", "/v1/access") => ok_json((controls.access_list)()),
        ("POST", "/v1/policies/simulate") => ok_json((controls.policy_simulate)(body)),
        ("POST", "/v1/explain") => ok_json((controls.explain)(body)),
        _ => return None,
    })
}

/// Upstreams, the cache, test queries, and zones.
fn resolution_route(r: &Request) -> Option<ApiResponse> {
    let (controls, body) = (&r.st.controls, r.body);
    if let Some(rest) = r.path.strip_prefix("/v1/zones/").filter(|o| !o.is_empty()) {
        return Some(zone_route(r, rest));
    }
    Some(match (r.method, r.path) {
        ("GET", "/v1/upstreams") => ok_json((controls.upstreams_list)()),
        ("POST", "/v1/upstreams") => {
            result_resp(upstream_field(body).and_then(|addr| (controls.upstream_add)(&addr)))
        }
        ("DELETE", "/v1/upstreams") => {
            result_resp(upstream_field(body).and_then(|addr| (controls.upstream_remove)(&addr)))
        }
        ("POST", "/v1/upstreams/test") => result_resp((controls.upstream_test)(body)),
        ("GET", "/v1/upstreams/authority-encryption") => ok_json((controls.authority_encryption)()),
        ("POST", "/v1/cache/flush") => ok_json((controls.cache_flush)()),
        ("POST", "/v1/resolve") => result_resp((controls.resolve_probe)(body)),
        ("GET", "/v1/zones") => ok_json((controls.zones_list)()),
        _ => return None,
    })
}

/// `/v1/zones/{origin}`, and its `/dnssec` and `/records`.
fn zone_route(r: &Request, rest: &str) -> ApiResponse {
    let controls = &r.st.controls;
    if let Some(origin) = rest.strip_suffix("/dnssec").filter(|o| !o.is_empty()) {
        return match r.method {
            "GET" => lookup_resp((controls.zone_dnssec)(origin)),
            _ => method_not_allowed(),
        };
    }
    if let Some(origin) = rest.strip_suffix("/records").filter(|o| !o.is_empty()) {
        return match r.method {
            "POST" => change_resp((controls.zone_record_add)(origin, r.body)),
            "DELETE" => change_resp((controls.zone_record_delete)(origin, r.body)),
            _ => method_not_allowed(),
        };
    }
    match r.method {
        "GET" => lookup_resp((controls.zone_get)(rest)),
        "PUT" => change_resp((controls.zone_put)(rest, r.body, r.caller.create_only)),
        "DELETE" => change_resp((controls.zone_delete)(rest)),
        _ => method_not_allowed(),
    }
}

/// The host (network adapters, firewall, boot service, DNS client), updates, the cluster, and
/// DHCP.
fn system_route(r: &Request) -> Option<ApiResponse> {
    let (controls, body) = (&r.st.controls, r.body);
    Some(match (r.method, r.path) {
        ("GET", "/v1/system/network-adapters") => result_resp((controls.net_adapters)()),
        ("POST", "/v1/system/firewall") => result_resp((controls.firewall_set)(body)),
        ("GET", "/v1/system/service") => ok_json((controls.boot_service_status)()),
        ("POST", "/v1/system/service") => result_resp((controls.boot_service_set)(body)),
        ("POST", "/v1/system/dns-client") => result_resp((controls.dns_client_set)(body)),
        ("POST", "/v1/system/dns-client/restore") => {
            result_resp((controls.dns_client_restore)(body))
        }
        ("GET", "/v1/system/update") => ok_json((controls.update_status)()),
        ("POST", "/v1/system/update/check") => conflict_resp((controls.update_check)()),
        ("POST", "/v1/system/update/apply") => match update_version(body) {
            Ok(version) => conflict_resp((controls.update_apply)(&version)),
            Err(error) => result_resp(Err(error)),
        },
        ("POST", "/v1/system/update/rollback") => conflict_resp((controls.update_rollback)()),
        ("GET", "/v1/cluster/nodes") => ok_json((controls.cluster_status)()),
        ("POST", "/v1/cluster/propose") => result_resp((controls.cluster_propose)(body)),
        ("GET", "/v1/dhcp/leases") => ok_json((controls.dhcp_leases)()),
        ("POST", "/v1/dhcp/leases") => change_resp((controls.dhcp_lease_put)(body)),
        ("GET", "/v1/dhcp/static") => ok_json((controls.dhcp_static_list)()),
        ("POST", "/v1/dhcp/static") => change_resp((controls.dhcp_static_add)(body)),
        ("DELETE", "/v1/dhcp/static") => {
            change_resp((controls.dhcp_static_remove)(&body_str(body, "identity")))
        }
        _ => return None,
    })
}

pub(super) fn status_code(s: &str) -> u16 {
    s.split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

fn ok_json(body: String) -> ApiResponse {
    ("200 OK", "application/json", body)
}

fn json_error(status: &'static str, error: &str) -> ApiResponse {
    (
        status,
        "application/json",
        format!("{{\"error\":{}}}", json::escape(error)),
    )
}

/// The callback's JSON, or its error answered with `failed`.
fn answer(r: Result<String, String>, failed: &'static str) -> ApiResponse {
    match r {
        Ok(body) => ok_json(body),
        Err(error) => json_error(failed, &error),
    }
}

pub(super) fn result_resp(r: Result<String, String>) -> ApiResponse {
    answer(r, "400 Bad Request")
}

/// Refuses a JSON body holding a field its endpoint does not list: whoever sent it expects
/// something this version does not do.
pub(super) fn refuse_unlisted_field(method: &str, path: &str, body: &str) -> Option<ApiResponse> {
    let field = unlisted_field(method, path, body)?;
    Some(result_resp(Err(format!(
        "`{field}` is not a field of this request"
    ))))
}

/// For a request naming something that may not exist; failures are 404.
fn lookup_resp(r: Result<String, String>) -> ApiResponse {
    answer(r, "404 Not Found")
}

/// For a valid request the current state cannot carry out; failures are 409.
fn conflict_resp(r: Result<String, String>) -> ApiResponse {
    answer(r, "409 Conflict")
}

fn change_resp(r: Result<String, ChangeError>) -> ApiResponse {
    let error = match r {
        Ok(body) => return ok_json(body),
        Err(error) => error,
    };
    let status = match error {
        ChangeError::Invalid(_) => "400 Bad Request",
        ChangeError::Missing(_) => "404 Not Found",
        ChangeError::Refused(_) => "409 Conflict",
        ChangeError::Exists(_) => "412 Precondition Failed",
        ChangeError::Failed(_) => "500 Internal Server Error",
    };
    json_error(status, &error.to_string())
}

fn counts_resp(r: Result<ListCounts, String>) -> ApiResponse {
    match r {
        Ok(c) => ok_json(format!("{{\"block\":{},\"allow\":{}}}", c.block, c.allow)),
        Err(e) => ("400 Bad Request", "text/plain", e),
    }
}

fn not_found() -> ApiResponse {
    (
        "404 Not Found",
        "text/plain",
        "Requested path not found".to_string(),
    )
}

fn method_not_allowed() -> ApiResponse {
    (
        "405 Method Not Allowed",
        "text/plain",
        "Method not allowed on this path".to_string(),
    )
}

/// The version the operator confirmed, from an update apply request.
fn update_version(body: &str) -> Result<String, String> {
    json::parse(body)
        .ok()
        .and_then(|json| {
            json.get("version")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .map(String::from)
        })
        .filter(|version| !version.is_empty())
        .ok_or_else(|| {
            "The request body must be an object with the version shown by the last check"
                .to_string()
        })
}

/// Reads and validates the upstream address in the body.
fn upstream_field(body: &str) -> Result<String, String> {
    let json =
        json::parse(body).map_err(|error| format!("Could not parse JSON request body: {error}"))?;
    json.get("addr")
        .and_then(json::Json::as_str)
        .map(str::trim)
        .filter(|addr| !addr.is_empty())
        .map(String::from)
        .ok_or_else(|| "addr must be a non-empty string".into())
}

fn body_str(body: &str, key: &str) -> String {
    json::parse(body)
        .ok()
        .and_then(|j| j.get(key).and_then(|v| v.as_str().map(String::from)))
        .unwrap_or_default()
}

fn body_bool(body: &str, key: &str) -> bool {
    json::parse(body)
        .ok()
        .and_then(|j| j.get(key).and_then(|v| v.as_bool()))
        .unwrap_or(false)
}

#[cfg(test)]
#[path = "../../tests/unit/api/route.rs"]
mod tests;
