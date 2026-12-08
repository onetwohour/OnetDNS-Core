//! Sends a request to its endpoint once the caller may use it.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use onetdns_core::{json, MutexExt};

use super::audit::{audit_actor, bearer_actor, AuditContext};
use super::caller::Caller;
use super::controls::{ChangeError, FilterApply, ListCounts};
use super::login::auth_status_body;
use super::openapi::openapi_json;
use super::stats::{
    metrics_only_json, metrics_text, recent_json, stats_history_json, stats_json, top_json,
};
use super::{ApiResponse, AppState};

/// Pending ACME HTTP-01 challenge responses by token.
static ACME_HTTP01: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

/// Serializes state-changing requests.
static CONTROL_MUTATION_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// A handler exempt from the request-level lock takes this around its own save.
pub fn control_mutation_lock() -> &'static Mutex<()> {
    CONTROL_MUTATION_LOCK.get_or_init(|| Mutex::new(()))
}

/// Some POSTs, such as validation and dry runs, change nothing; locking them would make
/// read-only requests wait on each other.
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
/// one list changes no config either, and the list refresh lock orders it.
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

/// Static assets and health first, then authentication and the read-only filter, then the
/// final match maps each path to its callback. A new path must also go into the OpenAPI
/// document; a test enforces they match.
pub(super) fn route(
    method: &str,
    target: &str,
    auth: &str,
    session: &str,
    body: &str,
    caller: &Caller,
    st: &AppState,
) -> (&'static str, &'static str, Vec<u8>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let peer_s = caller.label();

    if method == "GET" {
        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
            return match acme_http01().lock_recover().get(token) {
                Some(v) => ("200 OK", "text/plain", v.as_bytes().to_vec()),
                None => (
                    "404 Not Found",
                    "text/plain",
                    "Requested path not found".into(),
                ),
            };
        }
        if let Some(&(_, kind, body)) = PAGE_FILES.iter().find(|&&(at, ..)| at == path) {
            return ("200 OK", kind, body.to_vec());
        }
    }

    match (method, path) {
        ("GET", "/healthz") => return ("200 OK", "text/plain", "ok".into()),

        ("GET", "/readyz") => {
            return if st.readiness.load(std::sync::atomic::Ordering::Acquire) {
                ("200 OK", "text/plain", "ready".into())
            } else {
                ("503 Service Unavailable", "text/plain", "not ready".into())
            }
        }
        ("GET", "/openapi.json") => {
            return ("200 OK", "application/json", openapi_json().into_bytes())
        }

        ("GET", "/v1/auth") => {
            let token = auth.strip_prefix("Bearer ").unwrap_or("");
            let body = match st.auth.resolve(token, session) {
                Some(r) => {
                    let user = st
                        .auth
                        .session_name(session)
                        .unwrap_or_else(|| bearer_actor(token));
                    auth_status_body(st, caller, true, r.as_str(), &user)
                }
                None => auth_status_body(st, caller, false, "none", ""),
            };
            return ("200 OK", "application/json", body.into_bytes());
        }
        _ => {}
    }

    let token = auth.strip_prefix("Bearer ").unwrap_or("");
    let role = match st.auth.resolve(token, session) {
        Some(r) => r,
        None => {
            st.audit.record_actor(
                "none",
                &audit_actor(&st.auth, token, session),
                method,
                path,
                &peer_s,
                401,
            );
            return (
                "401 Unauthorized",
                "text/plain",
                "Authentication required".into(),
            );
        }
    };
    let actor = audit_actor(&st.auth, token, session);

    if !role.allows(method, path) {
        st.audit
            .record_actor(role.as_str(), &actor, method, path, &peer_s, 403);
        return (
            "403 Forbidden",
            "text/plain",
            "Read-only access cannot perform this action".into(),
        );
    }

    let state_changing = is_state_changing_request(method, path);

    if state_changing && !st.readiness.load(std::sync::atomic::Ordering::Acquire) {
        st.audit
            .record_actor(role.as_str(), &actor, method, path, &peer_s, 503);
        return (
            "503 Service Unavailable",
            "text/plain",
            "DNS service settings are being applied. Try again when they are ready".into(),
        );
    }

    let _mutation_guard = requires_control_mutation_lock(method, path)
        .then(|| control_mutation_lock().lock_recover());

    // A signed profile is DER, the one body that is not text.
    let out = if (method, path) == ("POST", "/v1/client-setup/apple-profile") {
        match (st.controls.client_apple_profile)(body) {
            Ok(profile) => ("200 OK", "application/x-apple-aspen-config", profile),
            Err(error) => {
                let (status, ctype, text) = result_resp(Err(error));
                (status, ctype, text.into_bytes())
            }
        }
    } else {
        let mut dispatch =
            || route_dispatch(method, path, query, session, body, caller.filter_apply, st);
        let (status, ctype, text) = if requires_control_mutation_lock(method, path) {
            (st.controls.cluster_write)(method, path, body, &mut dispatch)
        } else {
            dispatch()
        };
        (status, ctype, text.into_bytes())
    };

    let code = status_code(out.0);
    if method != "GET" || code >= 400 {
        st.audit.record_request_actor(
            AuditContext {
                role: role.as_str(),
                actor: &actor,
                method,
                path,
                peer: &peer_s,
                status: code,
            },
            body,
        );
    }
    out
}

/// Handles a request already authenticated and authorized. The caller writes the audit record,
/// since cluster consensus can turn the result into a failure and the record must show the
/// final response.
fn route_dispatch(
    method: &str,
    path: &str,
    query: &str,
    session: &str,
    body: &str,
    filter_apply: FilterApply,
    st: &AppState,
) -> ApiResponse {
    if let Some(rest) = path.strip_prefix("/v1/zones/").filter(|o| !o.is_empty()) {
        if let Some(origin) = rest.strip_suffix("/dnssec").filter(|o| !o.is_empty()) {
            let out: (&'static str, &'static str, String) = match method {
                "GET" => match (st.controls.zone_dnssec)(origin) {
                    Ok(j) => ("200 OK", "application/json", j),
                    Err(e) => (
                        "404 Not Found",
                        "application/json",
                        format!("{{\"error\":{}}}", json::escape(&e)),
                    ),
                },
                _ => (
                    "405 Method Not Allowed",
                    "text/plain",
                    "Method not allowed on this path".to_string(),
                ),
            };
            return out;
        }
        if let Some(origin) = rest.strip_suffix("/records").filter(|o| !o.is_empty()) {
            let out: (&'static str, &'static str, String) = match method {
                "POST" => match (st.controls.zone_record_add)(origin, body) {
                    Ok(j) => ("200 OK", "application/json", j),
                    Err(e) => (
                        "400 Bad Request",
                        "application/json",
                        format!("{{\"error\":{}}}", json::escape(&e)),
                    ),
                },
                "DELETE" => match (st.controls.zone_record_delete)(origin, body) {
                    Ok(j) => ("200 OK", "application/json", j),
                    Err(e) => (
                        "404 Not Found",
                        "application/json",
                        format!("{{\"error\":{}}}", json::escape(&e)),
                    ),
                },
                _ => (
                    "405 Method Not Allowed",
                    "text/plain",
                    "Method not allowed on this path".to_string(),
                ),
            };
            return out;
        }
        let origin = rest;
        let out: (&'static str, &'static str, String) = match method {
            "GET" => match (st.controls.zone_get)(origin) {
                Ok(j) => ("200 OK", "application/json", j),
                Err(e) => (
                    "404 Not Found",
                    "application/json",
                    format!("{{\"error\":{}}}", json::escape(&e)),
                ),
            },
            "PUT" => match (st.controls.zone_put)(origin, body) {
                Ok(j) => ("200 OK", "application/json", j),
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"error\":{}}}", json::escape(&e)),
                ),
            },
            "DELETE" => match (st.controls.zone_delete)(origin) {
                Ok(j) => ("200 OK", "application/json", j),
                Err(e) => (
                    "404 Not Found",
                    "application/json",
                    format!("{{\"error\":{}}}", json::escape(&e)),
                ),
            },
            _ => (
                "405 Method Not Allowed",
                "text/plain",
                "Method not allowed on this path".to_string(),
            ),
        };
        return out;
    }

    if method == "GET" {
        if let Some(range) = path.strip_prefix("/v1/stats/history/") {
            let out: (&'static str, &'static str, String) = match range.parse::<u64>() {
                Ok(value) if matches!(value, 60 | 300 | 3_600 | 86_400 | 604_800) => {
                    ("200 OK", "application/json", stats_history_json(st, value))
                }
                _ => (
                    "400 Bad Request",
                    "application/json",
                    "{\"error\":\"Unsupported stats range\"}".to_string(),
                ),
            };
            return out;
        }
    }

    if let Some(id_s) = path
        .strip_prefix("/v1/jobs/")
        .filter(|s| !s.is_empty() && *s != "refresh")
    {
        if method == "GET" {
            let out: (&'static str, &'static str, String) = match id_s.parse::<u64>() {
                Ok(id) => match (st.controls.job_get)(id) {
                    Ok(j) => ("200 OK", "application/json", j),
                    Err(e) => (
                        "404 Not Found",
                        "application/json",
                        format!("{{\"error\":{}}}", json::escape(&e)),
                    ),
                },
                Err(_) => (
                    "400 Bad Request",
                    "application/json",
                    "{\"error\":\"Invalid job ID\"}".to_string(),
                ),
            };
            return out;
        }
    }

    match (method, path) {
        ("GET", "/v1/stats") => ("200 OK", "application/json", stats_json(st)),
        ("GET", "/v1/metrics") => ("200 OK", "application/json", metrics_only_json(st)),
        ("GET", "/v1/queries") => ("200 OK", "application/json", recent_json(st)),
        ("GET", "/v1/querylog/search") => match crate::querylog::LogQuery::from_params(query) {
            Ok((search, limit)) => (
                "200 OK",
                "application/json",
                st.stats.search_json(&search, limit),
            ),
            Err(error) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&error)),
            ),
        },
        ("GET", "/v1/top") => ("200 OK", "application/json", top_json(st)),
        ("GET", "/v1/audit") => ("200 OK", "application/json", st.audit.json()),
        ("GET", "/v1/backup") => ("200 OK", "application/json", (st.controls.export)()),
        ("GET", "/metrics") => ("200 OK", "text/plain; version=0.0.4", metrics_text(st)),
        ("POST", "/v1/reload") => counts_resp((st.controls.reload)()),
        ("POST", "/v1/block") => counts_resp((st.controls.block_add)(&body_str(body, "domain"))),
        ("POST", "/v1/allow") => counts_resp((st.controls.allow_add)(&body_str(body, "domain"))),
        ("POST", "/v1/restore") => counts_resp((st.controls.import)(body)),
        ("POST", "/v1/services") => {
            let svc = body_str(body, "service");
            let en = body_bool(body, "enable");
            counts_resp((st.controls.service_set)(&svc, en, filter_apply))
        }
        ("POST", "/v1/safesearch") => {
            let en = body_bool(body, "enable");
            match (st.controls.safesearch_set)(en) {
                Ok(()) => (
                    "200 OK",
                    "application/json",
                    format!("{{\"safe_search\":{en}}}"),
                ),
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"error\":{}}}", json::escape(&e)),
                ),
            }
        }
        ("POST", "/v1/password") => {
            let Some(name) = st.auth.session_name(session) else {
                return (
                    "400 Bad Request",
                    "application/json",
                    "{\"error\":\"Sign in with a user account to change the password\"}"
                        .to_string(),
                );
            };
            let current = body_str(body, "current_password");
            let next = body_str(body, "new_password");

            if let Err(error) = crate::password::check_new_password(&next) {
                return (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"error\":{}}}", json::escape(&error.to_string())),
                );
            }
            match st.auth.verify_user(&name, &current) {
                crate::password::VerifyResult::Match => {}
                crate::password::VerifyResult::Mismatch => {
                    return (
                        "403 Forbidden",
                        "application/json",
                        "{\"error\":\"Current password is incorrect\"}".to_string(),
                    );
                }
                crate::password::VerifyResult::Busy => {
                    return (
                        "503 Service Unavailable",
                        "application/json",
                        "{\"error\":\"Too many password checks. Try again shortly\"}".to_string(),
                    );
                }
            }
            let hash = match crate::password::hash_password(&next) {
                Ok(hash) => hash,
                Err(error) => {
                    let status = match error {
                        crate::password::PasswordError::Busy => "503 Service Unavailable",
                        _ => "400 Bad Request",
                    };
                    return (
                        status,
                        "application/json",
                        format!("{{\"error\":{}}}", json::escape(&error.to_string())),
                    );
                }
            };
            match (st.controls.password_change)(&name, &hash) {
                Ok(j) => {
                    if !st.auth.update_user_hash(&name, hash) {
                        return (
                            "409 Conflict",
                            "application/json",
                            "{\"error\":\"The user account was deleted while changing the password\"}"
                                .to_string(),
                        );
                    }
                    st.auth.revoke_user_sessions(&name);
                    ("200 OK", "application/json", j)
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    format!("{{\"error\":{}}}", json::escape(&e)),
                ),
            }
        }
        ("POST", "/v1/querylog/clear") => match st.stats.clear_recent() {
            Ok(()) => (
                "200 OK",
                "application/json",
                "{\"cleared\":true}".to_string(),
            ),
            Err(e) => (
                "500 Internal Server Error",
                "application/json",
                format!(
                    "{{\"cleared\":false,\"error\":{}}}",
                    json::escape(&e.to_string())
                ),
            ),
        },

        ("POST", "/v1/config/validate") => match (st.controls.config_validate)(body) {
            Ok(()) => ("200 OK", "application/json", "{\"valid\":true}".to_string()),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"valid\":false,\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("POST", "/v1/config/diff") => match (st.controls.config_diff)(body) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("POST", "/v1/config/apply") => match (st.controls.config_apply)(body) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("POST", "/v1/config/set") => match (st.controls.config_set)(body, filter_apply) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("POST", "/v1/config/set/diff") => match (st.controls.config_set_diff)(body) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("GET", "/v1/config/schema") => {
            ("200 OK", "application/json", (st.controls.config_schema)())
        }
        ("POST", "/v1/upstreams/test") => match (st.controls.upstream_test)(body) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("POST", "/v1/cache/flush") => ("200 OK", "application/json", (st.controls.cache_flush)()),
        ("GET", "/v1/tokens") => ("200 OK", "application/json", (st.controls.tokens_list)()),
        ("POST", "/v1/tokens") => match (st.controls.token_add)(body) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("DELETE", "/v1/tokens") => match (st.controls.token_delete)(body) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "404 Not Found",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("GET", "/v1/rewrites") => ("200 OK", "application/json", (st.controls.rewrites_list)()),
        ("POST", "/v1/rewrites") => match (st.controls.rewrite_add)(body, filter_apply) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("DELETE", "/v1/rewrites") => match (st.controls.rewrite_delete)(body, filter_apply) {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "404 Not Found",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("GET", "/v1/services") => (
            "200 OK",
            "application/json",
            (st.controls.services_catalog)(),
        ),
        ("GET", "/v1/access") => ("200 OK", "application/json", (st.controls.access_list)()),
        ("GET", "/v1/tls") => ("200 OK", "application/json", (st.controls.tls_status)()),
        ("POST", "/v1/tls/validate") => match (st.controls.tls_validate)() {
            Ok(j) => ("200 OK", "application/json", j),
            Err(e) => (
                "400 Bad Request",
                "application/json",
                format!("{{\"error\":{}}}", json::escape(&e)),
            ),
        },
        ("POST", "/v1/tls/configure") => result_resp((st.controls.tls_configure)(body)),
        ("POST", "/v1/tls/revocation-check") => {
            result_resp((st.controls.tls_revocation_check)(body))
        }
        ("POST", "/v1/client-setup/stamps") => result_resp((st.controls.client_stamps)(body)),
        ("POST", "/v1/acme/issue") => result_resp((st.controls.acme_issue)(body)),
        ("POST", "/v1/config/rollback") => conflict_resp((st.controls.config_rollback)()),
        ("POST", "/v1/policies/simulate") => (
            "200 OK",
            "application/json",
            (st.controls.policy_simulate)(body),
        ),

        ("POST", "/v1/explain") => ("200 OK", "application/json", (st.controls.explain)(body)),
        ("POST", "/v1/resolve") => result_resp((st.controls.resolve_probe)(body)),
        ("GET", "/v1/cluster/nodes") => {
            ("200 OK", "application/json", (st.controls.cluster_status)())
        }
        ("POST", "/v1/cluster/propose") => result_resp((st.controls.cluster_propose)(body)),

        ("GET", "/v1/listeners") => (
            "200 OK",
            "application/json",
            (st.controls.listeners_status)(),
        ),
        ("GET", "/v1/system/network-adapters") => result_resp((st.controls.net_adapters)()),
        ("POST", "/v1/system/firewall") => result_resp((st.controls.firewall_set)(body)),
        ("GET", "/v1/system/service") => (
            "200 OK",
            "application/json",
            (st.controls.boot_service_status)(),
        ),
        ("POST", "/v1/system/service") => result_resp((st.controls.boot_service_set)(body)),
        ("POST", "/v1/system/dns-client") => result_resp((st.controls.dns_client_set)(body)),
        ("POST", "/v1/system/dns-client/restore") => {
            result_resp((st.controls.dns_client_restore)(body))
        }
        ("GET", "/v1/system/update") => {
            ("200 OK", "application/json", (st.controls.update_status)())
        }
        ("POST", "/v1/system/update/check") => conflict_resp((st.controls.update_check)()),
        ("POST", "/v1/system/update/apply") => match update_version(body) {
            Ok(version) => conflict_resp((st.controls.update_apply)(&version)),
            Err(error) => result_resp(Err(error)),
        },
        ("POST", "/v1/system/update/rollback") => conflict_resp((st.controls.update_rollback)()),
        ("GET", "/v1/zones") => ("200 OK", "application/json", (st.controls.zones_list)()),
        ("GET", "/v1/config") => ("200 OK", "application/json", (st.controls.config_desired)()),
        ("GET", "/v1/config/effective") => (
            "200 OK",
            "application/json",
            (st.controls.config_effective)(),
        ),
        ("GET", "/v1/config/status") => {
            ("200 OK", "application/json", (st.controls.config_status)())
        }
        ("POST", "/v1/config/reload") => result_resp((st.controls.config_reload)()),
        ("GET", "/v1/plugins") => (
            "200 OK",
            "application/json",
            (st.controls.plugins_metrics)(),
        ),
        ("GET", "/v1/filter/report") => {
            ("200 OK", "application/json", (st.controls.filter_report)())
        }
        ("GET", "/v1/filter/top-rules") => (
            "200 OK",
            "application/json",
            (st.controls.filter_top_rules)(),
        ),
        ("GET", "/v1/filter/sources") => {
            ("200 OK", "application/json", (st.controls.filter_sources)())
        }

        ("GET", "/v1/filter/subscriptions") => (
            "200 OK",
            "application/json",
            (st.controls.subscriptions_list)(),
        ),
        ("POST", "/v1/filter/subscriptions") => (st.controls.subscription_add)(body),
        ("DELETE", "/v1/filter/subscriptions") => {
            match (st.controls.subscription_remove)(&body_str(body, "url"), filter_apply) {
                Ok(j) => ("200 OK", "application/json", j),
                Err(e) => (
                    "404 Not Found",
                    "application/json",
                    format!("{{\"error\":{}}}", json::escape(&e)),
                ),
            }
        }
        ("PATCH", "/v1/filter/subscriptions") => {
            result_resp((st.controls.subscription_update)(body, filter_apply))
        }
        ("POST", "/v1/filter/subscriptions/refresh") => {
            (st.controls.subscription_refresh)(body, filter_apply)
        }
        ("GET", "/v1/filter/rules") => (
            "200 OK",
            "application/json",
            (st.controls.filter_rules_list)(),
        ),
        ("POST", "/v1/filter/rules") => {
            result_resp((st.controls.filter_rule_mutate)(body, true, filter_apply))
        }
        ("DELETE", "/v1/filter/rules") => {
            result_resp((st.controls.filter_rule_mutate)(body, false, filter_apply))
        }
        ("GET", "/v1/filter/apply") => (
            "200 OK",
            "application/json",
            (st.controls.filter_apply_status)(),
        ),
        ("GET", "/v1/clients") => ("200 OK", "application/json", (st.controls.clients_list)()),

        ("POST", "/v1/clients") => result_resp((st.controls.client_add)(body, filter_apply)),
        ("DELETE", "/v1/clients") => result_resp((st.controls.client_remove)(
            &body_str(body, "name"),
            filter_apply,
        )),
        ("PATCH", "/v1/clients") => result_resp((st.controls.client_update)(body, filter_apply)),
        ("GET", "/v1/upstreams") => ("200 OK", "application/json", (st.controls.upstreams_list)()),
        ("GET", "/v1/upstreams/authority-encryption") => (
            "200 OK",
            "application/json",
            (st.controls.authority_encryption)(),
        ),

        ("POST", "/v1/upstreams") => match upstream_field(body) {
            Ok(addr) => result_resp((st.controls.upstream_add)(&addr)),
            Err(error) => result_resp(Err(error)),
        },
        ("DELETE", "/v1/upstreams") => match upstream_field(body) {
            Ok(addr) => result_resp((st.controls.upstream_remove)(&addr)),
            Err(error) => result_resp(Err(error)),
        },
        ("GET", "/v1/jobs") => ("200 OK", "application/json", (st.controls.jobs_list)()),
        ("POST", "/v1/jobs/refresh") => ("200 OK", "application/json", (st.controls.job_refresh)()),
        ("GET", "/v1/dhcp/leases") => ("200 OK", "application/json", (st.controls.dhcp_leases)()),
        ("POST", "/v1/dhcp/leases") => result_resp((st.controls.dhcp_lease_put)(body)),
        ("GET", "/v1/dhcp/static") => (
            "200 OK",
            "application/json",
            (st.controls.dhcp_static_list)(),
        ),
        ("POST", "/v1/dhcp/static") => {
            change_resp((st.controls.dhcp_static_add)(body), "400 Bad Request")
        }
        ("DELETE", "/v1/dhcp/static") => change_resp(
            (st.controls.dhcp_static_remove)(&body_str(body, "identity")),
            "404 Not Found",
        ),
        _ => (
            "404 Not Found",
            "text/plain",
            "Requested path not found".to_string(),
        ),
    }
}

pub(super) fn status_code(s: &str) -> u16 {
    s.split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

fn counts_resp(r: Result<ListCounts, String>) -> (&'static str, &'static str, String) {
    match r {
        Ok(c) => (
            "200 OK",
            "application/json",
            format!("{{\"block\":{},\"allow\":{}}}", c.block, c.allow),
        ),
        Err(e) => ("400 Bad Request", "text/plain", e),
    }
}

pub(super) fn result_resp(r: Result<String, String>) -> (&'static str, &'static str, String) {
    match r {
        Ok(j) => ("200 OK", "application/json", j),
        Err(e) => (
            "400 Bad Request",
            "application/json",
            format!("{{\"error\":{}}}", json::escape(&e)),
        ),
    }
}

/// A refused change answers `refused`; one made but not saved is the server's failure.
fn change_resp(r: Result<String, ChangeError>, refused: &'static str) -> ApiResponse {
    let (status, error) = match r {
        Ok(j) => return ("200 OK", "application/json", j),
        Err(ChangeError::Refused(error)) => (refused, error),
        Err(ChangeError::Unsaved(error)) => ("500 Internal Server Error", error),
    };
    (
        status,
        "application/json",
        format!("{{\"error\":{}}}", json::escape(&error)),
    )
}

/// For a valid request the current state cannot carry out; failures are 409.
fn conflict_resp(r: Result<String, String>) -> ApiResponse {
    match r {
        Ok(j) => ("200 OK", "application/json", j),
        Err(e) => (
            "409 Conflict",
            "application/json",
            format!("{{\"error\":{}}}", json::escape(&e)),
        ),
    }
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
    let json::Json::Obj(fields) = json else {
        return Err("Upstream DNS request must be an object with a single addr string".into());
    };
    if fields.len() != 1 || fields[0].0 != "addr" {
        return Err("Upstream DNS request must contain only an addr string".into());
    }
    fields[0]
        .1
        .as_str()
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
mod tests;
