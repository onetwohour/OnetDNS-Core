use super::target::path_of;
use super::{AppResponse, HttpReply, STATUS_BAD_REQUEST, STATUS_UNSUPPORTED_MEDIA_TYPE};

pub const ODOH_MEDIA_TYPE: &str = "application/oblivious-dns-message";

pub const ODOH_CONFIGS_PATH: &str = "/.well-known/odohconfigs";

/// A type byte and two fields with 16-bit lengths.
pub const MAX_ODOH_MESSAGE: usize = 1 + 2 * (2 + u16::MAX as usize);

pub trait Oblivious {
    fn configs(&self) -> Option<Vec<u8>>;

    fn target(&self, message: &[u8]) -> ObliviousReply;

    fn proxy(&self, target_host: &str, target_path: &str, message: &[u8]) -> ObliviousReply;
}

pub enum ObliviousReply {
    Message(Vec<u8>),
    Status(&'static str),
    Drop,
    /// A proxy carries other clients' messages on the same connection.
    Unanswered,
    TargetStatus(u16),
    ProxyError {
        status: &'static str,
        error: &'static str,
    },
}

/// RFC 9540.
pub const OHTTP_GATEWAY_PATH: &str = "/.well-known/ohttp-gateway";
pub const OHTTP_REQUEST_MEDIA_TYPE: &str = "message/ohttp-req";
pub const OHTTP_RESPONSE_MEDIA_TYPE: &str = "message/ohttp-res";
pub const OHTTP_KEYS_MEDIA_TYPE: &str = "application/ohttp-keys";

pub trait ObliviousHttp {
    fn keys(&self) -> Option<Vec<u8>>;

    fn answer(&self, encapsulated: &[u8]) -> Option<GatewayReply>;

    fn relays(&self, path: &[u8]) -> bool;

    fn relay(&self, path: &[u8], encapsulated: &[u8]) -> ObliviousReply;
}

pub enum GatewayReply {
    Response(Vec<u8>),
    Status(&'static str),
    /// A relay carries other clients' requests on the same connection.
    Unanswered,
}

pub(super) enum Route {
    Doh,
    Respond(AppResponse<'static>),
    Drop,
}

impl Route {
    pub(super) fn or_else(self, next: impl FnOnce() -> Route) -> Route {
        match self {
            Route::Doh => next(),
            found => found,
        }
    }
}

pub(super) fn route_oblivious(
    method: &[u8],
    path: &[u8],
    oblivious_body: Option<&[u8]>,
    expected_path: &str,
    oblivious: Option<&dyn Oblivious>,
) -> Route {
    let path_only = path_of(path);
    if method == b"GET" && path_only == ODOH_CONFIGS_PATH.as_bytes() {
        return match oblivious.and_then(Oblivious::configs) {
            Some(configs) => Route::Respond(AppResponse::Http(HttpReply::odoh_configs(configs))),
            None => Route::Respond(AppResponse::Status("404")),
        };
    }
    let Some(body) = oblivious_body else {
        return Route::Doh;
    };
    let Some(oblivious) = oblivious else {
        return Route::Respond(AppResponse::Status(STATUS_UNSUPPORTED_MEDIA_TYPE));
    };
    // Segments after the DoH path name a client, which means nothing behind a proxy.
    if path_only != expected_path.as_bytes() {
        return Route::Respond(AppResponse::Status("404"));
    }
    if body.is_empty() {
        return Route::Respond(AppResponse::Status(STATUS_BAD_REQUEST));
    }
    let reply = match proxy_target(path) {
        Ok(None) => oblivious.target(body),
        Ok(Some((host, target_path))) => oblivious.proxy(&host, &target_path, body),
        Err(()) => ObliviousReply::ProxyError {
            status: STATUS_BAD_REQUEST,
            error: "http_request_error",
        },
    };
    relayed_route(reply, HttpReply::oblivious_message)
}

fn relayed_route(reply: ObliviousReply, message: fn(Vec<u8>) -> HttpReply) -> Route {
    let response = match reply {
        ObliviousReply::Message(body) => AppResponse::Http(message(body)),
        ObliviousReply::Status(status) => AppResponse::Status(status),
        ObliviousReply::Drop => return Route::Drop,
        ObliviousReply::Unanswered => AppResponse::Reset,
        ObliviousReply::TargetStatus(status) => AppResponse::Http(HttpReply::proxy_status(
            status.to_string().into(),
            format_args!("received-status={status}"),
        )),
        ObliviousReply::ProxyError { status, error } => AppResponse::Http(HttpReply::proxy_status(
            status.into(),
            format_args!("error={error}"),
        )),
    };
    Route::Respond(response)
}

pub(super) fn route_ohttp(
    method: &[u8],
    path: &[u8],
    ohttp_body: Option<&[u8]>,
    ohttp: Option<&dyn ObliviousHttp>,
) -> Route {
    let path_only = path_of(path);
    let at_gateway = path_only == OHTTP_GATEWAY_PATH.as_bytes();
    if method == b"GET" && at_gateway {
        return Route::Respond(match ohttp.and_then(|ohttp| ohttp.keys()) {
            Some(keys) => AppResponse::Http(HttpReply::ohttp_keys(keys)),
            None => AppResponse::Status("404"),
        });
    }
    let Some(body) = ohttp_body else {
        return Route::Doh;
    };
    let Some(ohttp) = ohttp else {
        return Route::Respond(AppResponse::Status(STATUS_UNSUPPORTED_MEDIA_TYPE));
    };
    let relays = !at_gateway && ohttp.relays(path_only);
    if !at_gateway && !relays {
        return Route::Respond(AppResponse::Status("404"));
    }
    if body.is_empty() {
        return Route::Respond(AppResponse::Status(STATUS_BAD_REQUEST));
    }
    if relays {
        return relayed_route(ohttp.relay(path_only, body), HttpReply::ohttp_response);
    }
    Route::Respond(match ohttp.answer(body) {
        None => AppResponse::Status("404"),
        Some(GatewayReply::Response(response)) => {
            AppResponse::Http(HttpReply::ohttp_response(response))
        }
        Some(GatewayReply::Status(status)) => AppResponse::Status(status),
        Some(GatewayReply::Unanswered) => AppResponse::Reset,
    })
}

fn proxy_target(path: &[u8]) -> Result<Option<(String, String)>, ()> {
    let Some(query) = path.splitn(2, |&b| b == b'?').nth(1) else {
        return Ok(None);
    };
    let mut host = None;
    let mut target_path = None;
    for pair in query.split(|&b| b == b'&') {
        let (name, value) = match pair.iter().position(|&b| b == b'=') {
            Some(index) => (&pair[..index], &pair[index + 1..]),
            None => (pair, &[][..]),
        };
        let slot = match name {
            b"targethost" => &mut host,
            b"targetpath" => &mut target_path,
            _ => continue,
        };
        if slot.replace(percent_decode(value)?).is_some() {
            return Err(());
        }
    }
    match (host, target_path) {
        (None, None) => Ok(None),
        (Some(host), Some(path)) if !host.is_empty() && path.starts_with('/') => {
            Ok(Some((host, path)))
        }
        _ => Err(()),
    }
}

fn percent_decode(raw: &[u8]) -> Result<String, ()> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let [high, low, ..] = *tail else {
                return Err(());
            };
            let digit = |c: u8| (c as char).to_digit(16).ok_or(());
            out.push((digit(high)? * 16 + digit(low)?) as u8);
            rest = &tail[2..];
        } else {
            out.push(byte);
            rest = tail;
        }
    }
    if !out.iter().all(|byte| byte.is_ascii_graphic()) {
        return Err(());
    }
    String::from_utf8(out).map_err(|_| ())
}

#[cfg(test)]
#[path = "../../tests/unit/server/oblivious.rs"]
mod tests;
