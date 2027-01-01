use std::sync::{Mutex, OnceLock};

use super::caller::Caller;
use super::AppState;

static CONTROL_MUTATION_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// A handler exempt from the request lock takes this around its own save.
pub fn control_mutation_lock() -> &'static Mutex<()> {
    CONTROL_MUTATION_LOCK.get_or_init(|| Mutex::new(()))
}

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

/// Requests not locked here also skip cluster consensus.
pub(super) fn requires_control_mutation_lock(method: &str, path: &str) -> bool {
    let locks_later = path.starts_with("/v1/cluster/")
        || path.starts_with("/v1/system/update/")
        || method == "POST"
            && matches!(
                path,
                "/v1/filter/subscriptions" | "/v1/filter/subscriptions/refresh"
            );
    is_state_changing_request(method, path) && !locks_later
}

pub(super) struct Request<'a> {
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    pub(super) query: &'a str,
    pub(super) session: &'a str,
    pub(super) body: &'a str,
    pub(super) caller: &'a Caller,
    pub(super) st: &'a AppState,
}

#[cfg(test)]
#[path = "../../tests/unit/api/request.rs"]
mod tests;
