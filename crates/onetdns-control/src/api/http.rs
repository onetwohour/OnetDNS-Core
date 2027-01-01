use std::net::SocketAddr;

use onetdns_core::json;
use onetdns_core::memory::{Body, Buffer, Share};

use super::admission::Incoming;
use super::failures::record_control_error;
use super::head::{session_cookies, Head};
use super::live::{subscribe, Subscriber};
use super::login::{handle_auth, handle_login, handle_logout, handle_setup};
use super::route::{refuse_unlisted_field, route, unauthenticated};
use super::AppState;
use crate::api::halt::{bad_request, overloaded, too_large, unpayable, Halt};
use crate::api::request::is_state_changing_request;
use crate::api::response::Response;

pub(super) enum Outcome {
    Response(Response),
    Dashboard(Subscriber),
}

pub(super) fn answer(request: Incoming, st: &AppState) -> Outcome {
    serve(request, st).unwrap_or_else(|halt| Outcome::Response(halt.response()))
}

fn serve(request: Incoming, st: &AppState) -> Result<Outcome, Halt> {
    if request.missing() > 0 {
        return bad_request("HTTP request body was not fully received");
    }
    let Incoming {
        head,
        caller,
        session,
        signed_in,
        fields,
        body,
        ..
    } = request;
    let (body, paid) = read_body(&head, body, caller.peer, st)?;
    let (method, path) = (head.method.as_str(), head.path());
    let auth = head.authorization();
    // Before any session, so `route` never sees these bodies.
    if head.opens_session() {
        if let Some((status, ctype, text)) = refuse_unlisted_field(method, path, &body) {
            let response = Response::new(status, ctype, Body::Owned(text.into_bytes()));
            return Ok(Outcome::Response(response));
        }
    }
    let response = match (method, path) {
        ("POST", "/v1/setup") => handle_setup(&body, &caller, st),
        ("POST", "/v1/login") => handle_login(&body, &caller, st),
        ("POST", "/v1/logout") => {
            let sessions = session_cookies(&head.cookie, caller.cookie_name());
            handle_logout(sessions, &caller, st)
        }
        ("GET", "/v1/auth") => handle_auth(auth, &session, &caller, st),
        ("GET", "/v1/dashboard/ws") => {
            paid.resize(paid.held(), fields);
            let joined = subscribe(auth, &session, &head.websocket, &caller, paid, st);
            return Ok(joined.map_or_else(Outcome::Response, Outcome::Dashboard));
        }
        _ if head.mutates() && !signed_in => {
            let refused = unauthenticated(method, path, head.bearer(), &session, &caller, st);
            Response::new(refused.status, refused.ctype, refused.body)
        }
        _ => {
            let mut answer = route(method, &head.target, auth, &session, &body, &caller, st);
            drop(body);
            paid.resize(paid.held(), fields);
            if signed_in {
                pay_for(&mut answer.body, method, path, caller.peer, st)?;
            }
            let response = Response::new(answer.status, answer.ctype, answer.body);
            match answer.etag {
                Some(tag) => response.with("etag", format!("\"{tag}\"")),
                None => response,
            }
        }
    };
    Ok(Outcome::Response(response))
}

fn read_body(
    head: &Head,
    body: Buffer,
    peer: Option<SocketAddr>,
    st: &AppState,
) -> Result<(String, Share), Halt> {
    let given = !body.is_empty();
    if given && !content_type_allowed(&head.method, head.path(), head.content_type.as_deref()) {
        record_control_error(
            "content_type",
            peer,
            "Content-Type is missing or unsupported",
        );
        return Err(Halt::Refused(
            "415 Unsupported Media Type",
            "Content-Type header is missing or unsupported",
        ));
    }
    let (bytes, paid) = body.into_parts();
    let length = bytes.len();
    let text =
        String::from_utf8(bytes).or_else(|_| bad_request("Request body must be valid UTF-8"))?;
    let parse = match media_type(head.content_type.as_deref()) {
        _ if !given => 0,
        "application/json" => json::memory_bound(&text),
        _ if takes_config_fragment(head.path()) => st.controls.config_parse_memory(&text),
        _ => 0,
    };
    if !paid.resize(0, parse) {
        return Err(
            if paid.held().saturating_add(parse) > paid.budget().limit() {
                too_large(peer, length)
            } else {
                overloaded(peer)
            },
        );
    }
    Ok((text, paid))
}

/// Unpaid, a read is refused, but a change still goes out.
fn pay_for(
    body: &mut Body,
    method: &str,
    path: &str,
    peer: Option<SocketAddr>,
    st: &AppState,
) -> Result<(), Halt> {
    match body.pay(&st.requests) {
        Err(bytes) if !is_state_changing_request(method, path) => {
            Err(unpayable(bytes, st.requests.limit(), peer))
        }
        _ => Ok(()),
    }
}

fn media_type(value: Option<&str>) -> &str {
    value
        .and_then(|raw| raw.split(';').next())
        .unwrap_or("")
        .trim()
}

/// The CSRF defense: refuses what a browser can send without a preflight.
fn content_type_allowed(method: &str, path: &str, value: Option<&str>) -> bool {
    if matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return true;
    }
    if value.is_none() {
        return false;
    }
    let media_type = media_type(value);
    if path.starts_with("/v1/zones/") {
        if path.ends_with("/records") {
            return match method {
                "POST" | "PUT" => {
                    matches!(media_type, "text/plain" | "application/dns-zone")
                }
                "DELETE" => media_type == "application/json",
                _ => false,
            };
        }
        return matches!(method, "POST" | "PUT")
            && matches!(media_type, "text/plain" | "application/dns-zone");
    }
    if path == "/v1/restore" || path == "/v1/config/set" {
        return media_type == "application/json";
    }
    if takes_config_fragment(path) {
        return matches!(media_type, "text/plain" | "application/toml");
    }
    media_type == "application/json"
}

fn takes_config_fragment(path: &str) -> bool {
    matches!(
        path,
        "/v1/config/validate" | "/v1/config/diff" | "/v1/config/apply"
    )
}

#[cfg(test)]
#[path = "../../tests/unit/api/http.rs"]
mod tests;
