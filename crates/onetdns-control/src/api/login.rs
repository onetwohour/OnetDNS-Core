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
#[path = "../../tests/unit/api/login.rs"]
mod tests;
