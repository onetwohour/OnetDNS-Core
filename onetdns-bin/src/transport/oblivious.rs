pub(crate) mod relay;

use std::net::SocketAddr;
use std::sync::Arc;

use onetdns_forward::odoh::{self, OdohError, TargetKey};
use onetdns_forward::ohttp::{self, GatewayError, GatewayKey};
use onetdns_http2::{bhttp, AppResponse, HttpReply, Oblivious, ObliviousMedia};
use onetdns_proto::{Message, ResponseCode};
use onetdns_runtime::observe;
use zeroize::Zeroizing;

use self::relay::{Destination, Forwarder};
use super::doh::http_freshness_secs;
use crate::native::error_resp;
use crate::resolver::upstream::split_authority;

pub(crate) struct ObliviousDoh {
    pub(crate) target: Option<TargetKey>,
    pub(crate) gateway: Option<GatewayKey>,
    pub(crate) odoh_targets: Vec<Arc<Destination>>,
    pub(crate) ohttp_relays: Vec<(String, Arc<Destination>)>,
    pub(crate) forwarder: Arc<Forwarder>,
}

pub(super) enum Route<'a> {
    Here(AppResponse<'static>),
    Open(Sealed<'a>),
    Relay(&'a Arc<Destination>, ObliviousMedia, &'a [u8]),
}

impl Route<'_> {
    fn status(status: &'static str) -> Self {
        Route::Here(AppResponse::Status(status))
    }

    fn reply(reply: HttpReply) -> Self {
        Route::Here(AppResponse::Http(reply))
    }
}

impl ObliviousDoh {
    pub(crate) fn serves(&self) -> bool {
        self.serves_odoh() || self.serves_ohttp()
    }

    fn serves_odoh(&self) -> bool {
        self.target.is_some() || !self.odoh_targets.is_empty()
    }

    fn serves_ohttp(&self) -> bool {
        self.gateway.is_some() || !self.ohttp_relays.is_empty()
    }

    pub(super) fn route<'a>(&'a self, request: Oblivious<'a>) -> Route<'a> {
        let (target, gateway) = (self.target.as_ref(), self.gateway.as_ref());
        match request {
            Oblivious::OdohConfigs => target.map_or(Route::status("404"), |target| {
                Route::reply(HttpReply::odoh_configs(target.configs()))
            }),
            Oblivious::OhttpKeys => gateway.map_or(Route::status("404"), |gateway| {
                Route::reply(HttpReply::ohttp_keys(gateway.keys().to_vec()))
            }),
            Oblivious::Odoh(_) | Oblivious::OdohProxied { .. } if !self.serves_odoh() => {
                Route::status("415")
            }
            Oblivious::Ohttp(_) | Oblivious::OhttpRelayed { .. } if !self.serves_ohttp() => {
                Route::status("415")
            }
            Oblivious::Odoh(message) => match target {
                Some(target) => Route::Open(Sealed::Odoh(target, message)),
                // Only a proxy here, and the request did not say where to relay.
                None => Route::reply(HttpReply::proxy_error("400", "http_request_error")),
            },
            Oblivious::OdohProxied {
                host,
                path,
                message,
            } => match self.proxies_to(&host, &path) {
                Some(to) => Route::Relay(to, ObliviousMedia::Odoh, message),
                None => Route::Here(denied()),
            },
            Oblivious::Ohttp(message) => match gateway {
                Some(gateway) => Route::Open(Sealed::Ohttp(gateway, message)),
                None => Route::status("404"),
            },
            Oblivious::OhttpRelayed { path, message } => match self.relays_to(path) {
                Some(to) => Route::Relay(to, ObliviousMedia::Ohttp, message),
                None => Route::status("404"),
            },
        }
    }

    /// `targethost` may carry the port; 443 may be left out.
    fn proxies_to(&self, host: &str, path: &str) -> Option<&Arc<Destination>> {
        let (host, port) = split_authority(host)?;
        let port = port.unwrap_or(443);
        let mut targets = self.odoh_targets.iter();
        targets.find(|target| target.is(host, port, path))
    }

    pub(super) fn relays_to(&self, path: &[u8]) -> Option<&Arc<Destination>> {
        let mut relays = self.ohttp_relays.iter();
        let found = relays.find(|(relay, _)| relay.as_bytes() == path);
        found.map(|(_, gateway)| gateway)
    }
}

pub(super) fn denied() -> AppResponse<'static> {
    AppResponse::Http(HttpReply::proxy_error("403", "http_request_denied"))
}

pub(super) enum Sealed<'a> {
    Odoh(&'a TargetKey, &'a [u8]),
    Ohttp(&'a GatewayKey, &'a [u8]),
}

pub(super) struct Opened {
    pub query: Zeroizing<Vec<u8>>,
    pub answer: AnswerKey,
}

impl Sealed<'_> {
    pub(super) fn open(
        self,
        doh_path: &str,
        peer: SocketAddr,
    ) -> Result<Opened, AppResponse<'static>> {
        match self {
            Sealed::Odoh(target, message) => {
                let (query, key) = target.open_query(message).map_err(|error| {
                    observe::record_error("odoh", "open_query", Some(peer), error);
                    // 401 tells a client holding an old config to fetch the current one.
                    AppResponse::Status(match error {
                        OdohError::UnknownKey => "401",
                        _ => "400",
                    })
                })?;
                let answer = AnswerKey::Odoh(key);
                Ok(Opened { query, answer })
            }
            Sealed::Ohttp(gateway, message) => {
                let (request, key) = gateway.open_request(message).map_err(|error| {
                    observe::record_error("ohttp", "open_request", Some(peer), error);
                    // RFC 9458 leaves the choice of a 4xx to the gateway.
                    AppResponse::Status(match error {
                        GatewayError::Malformed => "400",
                        _ => "422",
                    })
                })?;
                let answer = AnswerKey::Ohttp(key);
                match bhttp::doh_query(&request, doh_path) {
                    Ok(query) => Ok(Opened {
                        query: Zeroizing::new(query),
                        answer,
                    }),
                    Err(status) => Err(answer.seal(Err(status), peer)),
                }
            }
        }
    }
}

pub(super) enum AnswerKey {
    Odoh(odoh::ResponseKey),
    Ohttp(ohttp::ResponseKey),
}

impl AnswerKey {
    pub(super) fn seal(
        self,
        answer: Result<&[u8], &'static str>,
        peer: SocketAddr,
    ) -> AppResponse<'static> {
        let (media, sealed) = match (self, answer) {
            (AnswerKey::Odoh(_), Err(status)) => return AppResponse::Status(status),
            (AnswerKey::Odoh(key), Ok(wire)) => match key.seal(wire) {
                Ok(sealed) => (ObliviousMedia::Odoh, sealed),
                Err(error) => {
                    observe::record_error("odoh", "seal_response", Some(peer), error);
                    return AppResponse::Status("502");
                }
            },
            (AnswerKey::Ohttp(key), answer) => {
                let answer = answer.map(|wire| (wire, http_freshness_secs(wire)));
                let response = bhttp::doh_response(answer);
                (ObliviousMedia::Ohttp, key.seal(&response))
            }
        };
        AppResponse::Http(HttpReply::sealed(media, sealed))
    }
}

/// The proxy's address stands for every client, so it must authorize none of them.
pub(super) fn refused_unless_query(dns: &[u8]) -> Option<Result<Vec<u8>, &'static str>> {
    let opcode = dns.get(2).map_or(0, |flags| flags >> 3 & 0xf);
    (opcode != 0).then(|| {
        let request = Message::parse(dns).map_err(|_| "400")?;
        let refused = error_resp(&request, ResponseCode::Refused).try_encode();
        refused.map_err(|_| "400")
    })
}

#[cfg(test)]
#[path = "../../tests/unit/transport/oblivious.rs"]
mod tests;
