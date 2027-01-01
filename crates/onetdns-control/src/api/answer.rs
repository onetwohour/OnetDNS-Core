use onetdns_core::memory::Body;
use onetdns_core::{json, ChangeError};

use super::controls::ListCounts;
use super::halt::Halt;
use super::ApiResponse;

pub(super) struct Answer {
    pub(super) status: &'static str,
    pub(super) ctype: &'static str,
    pub(super) body: Body<'static>,
    pub(super) etag: Option<String>,
}

impl Answer {
    pub(super) fn new(status: &'static str, ctype: &'static str, body: Body<'static>) -> Self {
        Self {
            status,
            ctype,
            body,
            etag: None,
        }
    }

    pub(super) fn text(status: &'static str, reason: &'static str) -> Self {
        Self::new(status, "text/plain", Body::Fixed(reason.as_bytes()))
    }
}

impl From<ApiResponse> for Answer {
    fn from((status, ctype, text): ApiResponse) -> Self {
        Self::new(status, ctype, Body::Owned(text.into_bytes()))
    }
}

pub(super) fn status_code(s: &str) -> u16 {
    s.split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

pub(super) fn ok_json(body: String) -> ApiResponse {
    ("200 OK", "application/json", body)
}

pub(super) fn json_error(status: &'static str, error: &str) -> ApiResponse {
    (
        status,
        "application/json",
        format!("{{\"error\":{}}}", json::escape(error)),
    )
}

fn answer(r: Result<String, String>, failed: &'static str) -> ApiResponse {
    match r {
        Ok(body) => ok_json(body),
        Err(error) => json_error(failed, &error),
    }
}

pub(super) fn result_resp(r: Result<String, String>) -> ApiResponse {
    answer(r, "400 Bad Request")
}

pub(super) fn lookup_resp(r: Result<String, String>) -> ApiResponse {
    answer(r, "404 Not Found")
}

pub(super) fn conflict_resp(r: Result<String, String>) -> ApiResponse {
    answer(r, "409 Conflict")
}

pub(super) fn change_resp(r: Result<String, ChangeError>) -> ApiResponse {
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

pub(super) fn counts_resp(r: Result<ListCounts, String>) -> ApiResponse {
    match r {
        Ok(c) => ok_json(format!("{{\"block\":{},\"allow\":{}}}", c.block, c.allow)),
        Err(e) => ("400 Bad Request", "text/plain", e),
    }
}

pub(super) fn not_found() -> ApiResponse {
    (
        "404 Not Found",
        "text/plain",
        "Requested path not found".to_string(),
    )
}

pub(super) fn method_not_allowed() -> ApiResponse {
    (
        "405 Method Not Allowed",
        "text/plain",
        "Method not allowed on this path".to_string(),
    )
}

impl From<Halt> for Answer {
    fn from(halt: Halt) -> Self {
        let (status, reason) = halt.parts();
        Self::text(status, reason)
    }
}
