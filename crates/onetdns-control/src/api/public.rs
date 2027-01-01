use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use onetdns_core::memory::Body;
use onetdns_core::MutexExt;

use super::answer::{not_found, ok_json, Answer};
use super::audit::bearer_actor;
use super::caller::Caller;
use super::login::auth_status_body;
use super::openapi::openapi_json;
use super::AppState;

static ACME_HTTP01: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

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

/// base.js comes first, since the others extend its classes.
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

/// Unauthenticated: browsers request the icon on their own, and a 401 reads as a break-in.
#[cfg(feature = "dashboard")]
pub(super) const PAGE_FILES: &[(&str, &str, &[u8])] = &[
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
pub(super) const PAGE_FILES: &[(&str, &str, &[u8])] = &[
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

pub(super) fn public_route(
    method: &str,
    path: &str,
    auth: &str,
    session: &str,
    caller: &Caller,
    st: &AppState,
) -> Option<Answer> {
    if method == "GET" {
        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
            let key = acme_http01().lock_recover().get(token).cloned();
            let answer = key.map_or_else(not_found, |key| ("200 OK", "text/plain", key));
            return Some(answer.into());
        }
        if let Some(&(_, kind, body)) = PAGE_FILES.iter().find(|&&(at, ..)| at == path) {
            return Some(Answer::new("200 OK", kind, Body::Fixed(body)));
        }
    }
    Some(match (method, path) {
        ("GET", "/healthz") => Answer::text("200 OK", "ok"),
        ("GET", "/readyz") if st.readiness.load(std::sync::atomic::Ordering::Acquire) => {
            Answer::text("200 OK", "ready")
        }
        ("GET", "/readyz") => Answer::text("503 Service Unavailable", "not ready"),
        ("GET", "/openapi.json") => {
            let document = Body::Fixed(openapi_json().as_bytes());
            Answer::new("200 OK", "application/json", document)
        }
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
            ok_json(body).into()
        }
        _ => return None,
    })
}

#[cfg(test)]
#[path = "../../tests/unit/api/public.rs"]
mod tests;
