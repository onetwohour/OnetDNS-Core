//! Oblivious DoH (RFC 9230) and Oblivious HTTP (RFC 9458) on a DoH listener: the traits an
//! implementor fills in, and the routes that reach them.

use super::{
    AppResponse, HttpReply, STATUS_BAD_GATEWAY, STATUS_BAD_REQUEST, STATUS_UNSUPPORTED_MEDIA_TYPE,
};

pub const ODOH_MEDIA_TYPE: &str = "application/oblivious-dns-message";

/// Where an Oblivious DoH target publishes its ObliviousDoHConfigs.
pub const ODOH_CONFIGS_PATH: &str = "/.well-known/odohconfigs";

/// The largest ObliviousDoHMessage: a type byte and two fields with 16-bit lengths.
pub const MAX_ODOH_MESSAGE: usize = 1 + 2 * (2 + u16::MAX as usize);

/// Oblivious DoH (RFC 9230) on a DoH listener. This crate only routes requests by media type, path
/// and the proxy variables; the implementor opens, resolves, seals and relays.
pub trait Oblivious {
    /// The ObliviousDoHConfigs served at `ODOH_CONFIGS_PATH`; `None` when this listener is not a
    /// target.
    fn configs(&self) -> Option<Vec<u8>>;

    /// An ObliviousDoHMessage POSTed to the DoH path for this server to answer.
    fn target(&self, message: &[u8]) -> ObliviousReply;

    /// An ObliviousDoHMessage to relay to the target the `targethost` and `targetpath` variables
    /// name, both percent-decoded.
    fn proxy(&self, target_host: &str, target_path: &str, message: &[u8]) -> ObliviousReply;
}

pub enum ObliviousReply {
    /// A 200 carrying this ObliviousDoHMessage.
    Message(Vec<u8>),
    Status(&'static str),
    /// No response; the connection closes, as for a DNS query the handler does not answer.
    Drop,
    /// No response to this message alone. A proxy carries other clients' messages on the same
    /// connection, so closing it would drop theirs too.
    Unanswered,
    /// The target's non-200 status, passed on with Proxy-Status `received-status`.
    TargetStatus(u16),
    /// The proxy relayed nothing back: this status, and the Proxy-Status error type saying why.
    ProxyError {
        status: &'static str,
        error: &'static str,
    },
}

/// RFC 9540's Oblivious Gateway Resource: POST takes encapsulated requests, GET returns the key
/// configuration.
pub const OHTTP_GATEWAY_PATH: &str = "/.well-known/ohttp-gateway";
pub const OHTTP_REQUEST_MEDIA_TYPE: &str = "message/ohttp-req";
pub const OHTTP_RESPONSE_MEDIA_TYPE: &str = "message/ohttp-res";
pub const OHTTP_KEYS_MEDIA_TYPE: &str = "application/ohttp-keys";

/// The largest Encapsulated Response a relay passes on. A DNS answer of any size fits with its
/// Binary HTTP framing and padding.
pub const MAX_OHTTP_RESPONSE: usize = 128 * 1024;

/// Oblivious HTTP (RFC 9458) on this listener: a gateway in front of its DoH path, relay resources,
/// or both. This crate routes the requests; the implementor decapsulates, answers, encapsulates
/// and relays.
pub trait ObliviousHttp {
    /// The `application/ohttp-keys` body served by GET at `OHTTP_GATEWAY_PATH`; `None` when this
    /// listener is no gateway.
    fn keys(&self) -> Option<Vec<u8>>;

    /// An Encapsulated Request POSTed to `OHTTP_GATEWAY_PATH`; `None` when this listener is no
    /// gateway.
    fn answer(&self, encapsulated: &[u8]) -> Option<GatewayReply>;

    /// Whether `path`, without its query, is one of this listener's relay resources.
    fn relays(&self, path: &[u8]) -> bool;

    /// An Encapsulated Request POSTed to a path `relays` accepted, passed to that resource's
    /// gateway.
    fn relay(&self, path: &[u8], encapsulated: &[u8]) -> ObliviousReply;
}

pub enum GatewayReply {
    /// A 200 carrying this Encapsulated Response.
    Response(Vec<u8>),
    /// An error found before the request could be decapsulated, so it cannot be encapsulated
    /// either.
    Status(&'static str),
    /// No response to this request alone. A relay carries other clients' requests on the same
    /// connection, so closing it would drop theirs too.
    Unanswered,
}

pub(super) enum Route {
    Doh,
    Respond(AppResponse),
    /// Send nothing and close the connection.
    Drop,
}

/// Routes the Oblivious DoH requests; everything else stays DoH. `oblivious_body` is the body of a
/// POST whose content type is the ODoH one.
pub(super) fn route_oblivious(
    method: &[u8],
    path: &[u8],
    oblivious_body: Option<&[u8]>,
    expected_path: &str,
    oblivious: Option<&dyn Oblivious>,
) -> Route {
    let path_only = path.split(|&b| b == b'?').next().unwrap_or(b"");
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
    // Path segments after the DoH path name a client, which means nothing for a message the proxy
    // relayed.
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
    relayed_route(reply, HttpReply::oblivious_message, MAX_ODOH_MESSAGE)
}

/// The response for what the ODoH or OHTTP implementor decided. `message` wraps a 200 body in the
/// protocol's media type; a body over `max` is a server problem.
fn relayed_route(reply: ObliviousReply, message: fn(Vec<u8>) -> HttpReply, max: usize) -> Route {
    let response = match reply {
        ObliviousReply::Message(body) if body.len() <= max => AppResponse::Http(message(body)),
        ObliviousReply::Message(_) => AppResponse::Status(STATUS_BAD_GATEWAY),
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

/// Routes Oblivious HTTP: the gateway's key configuration and requests, and the relay resources.
/// `Route::Doh` leaves the request to the other routes. `ohttp_body` is the body of a POST whose
/// content type is `message/ohttp-req`.
pub(super) fn route_ohttp(
    method: &[u8],
    path: &[u8],
    ohttp_body: Option<&[u8]>,
    ohttp: Option<&dyn ObliviousHttp>,
) -> Route {
    let path_only = path.split(|&b| b == b'?').next().unwrap_or(b"");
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
        return relayed_route(
            ohttp.relay(path_only, body),
            HttpReply::ohttp_response,
            MAX_OHTTP_RESPONSE,
        );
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

/// The `targethost` and `targetpath` variables of a proxy request, percent-decoded. `Ok(None)`
/// when neither is there. Each must appear once, decode to printable ASCII, and the path must
/// start with `/`; anything else is a malformed proxy request.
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
mod tests;
