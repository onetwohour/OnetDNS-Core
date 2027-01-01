use std::net::SocketAddr;

use onetdns_config::Config;
use onetdns_forward::odoh::{self, OdohError, TargetKey};
use onetdns_forward::ohttp::{self, GatewayError, GatewayKey};
use onetdns_http2::{bhttp, AppResponse, HttpReply, Oblivious, ObliviousMedia};
use onetdns_proto::{Message, ResponseCode};
use onetdns_resolver::answer::error_resp;
use onetdns_runtime::{observe, Relay, RelayTo};
use onetdns_server::Relays;
use zeroize::Zeroizing;

use super::freshness::http_freshness_secs;
use crate::transport::key_file;

#[derive(Default)]
pub(super) struct ObliviousDoh {
    pub target: Option<TargetKey>,
    pub gateway: Option<GatewayKey>,
}

pub(super) enum Route<'a> {
    Here(AppResponse<'static>),
    Open(Sealed<'a>),
    Relay(Relay<'a>),
}

impl Route<'_> {
    fn status(status: &'static str) -> Self {
        Route::Here(AppResponse::Status(status))
    }

    fn reply(reply: HttpReply<'static>) -> Self {
        Route::Here(AppResponse::Http(reply))
    }
}

impl ObliviousDoh {
    pub(super) fn route<'a>(&'a self, relays: &Relays, request: &'a Oblivious<'a>) -> Route<'a> {
        let (target, gateway) = (self.target.as_ref(), self.gateway.as_ref());
        let odoh = target.is_some() || relays.proxies_odoh();
        let ohttp = gateway.is_some() || relays.relays_ohttp();
        match request {
            Oblivious::OdohConfigs => target.map_or(Route::status("404"), |target| {
                Route::reply(HttpReply::odoh_configs(target.configs()))
            }),
            Oblivious::OhttpKeys => gateway.map_or(Route::status("404"), |gateway| {
                Route::reply(HttpReply::ohttp_keys(gateway.keys().to_vec()))
            }),
            Oblivious::Odoh(_) | Oblivious::OdohProxied { .. } if !odoh => Route::status("415"),
            Oblivious::Ohttp(_) | Oblivious::OhttpRelayed { .. } if !ohttp => Route::status("415"),
            Oblivious::Odoh(message) => match target {
                Some(target) => Route::Open(Sealed::Odoh(target, message)),
                // Only a proxy here, and the request did not say where to relay.
                None => Route::reply(HttpReply::proxy_error("400", "http_request_error")),
            },
            Oblivious::OdohProxied {
                host,
                path,
                message,
            } => Route::Relay(Relay {
                to: RelayTo::Target { host, path },
                message,
            }),
            Oblivious::Ohttp(message) => match gateway {
                Some(gateway) => Route::Open(Sealed::Ohttp(gateway, message)),
                None => Route::status("404"),
            },
            Oblivious::OhttpRelayed { path, message } => Route::Relay(Relay {
                to: RelayTo::GatewayOf { relay: path },
                message,
            }),
        }
    }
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
                (ObliviousMedia::Ohttp, key.seal(answer))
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

/// Clients and relays cache its public half, so it must not change on restart.
fn load_or_create_hpke_key(
    config_path: Option<&std::path::Path>,
    file_name: &str,
    key: &str,
) -> Result<onetdns_tls::hpke::PrivateKey, String> {
    let seed = key_file::load_or_create(config_path, file_name, key)?;
    Ok(onetdns_tls::hpke::PrivateKey::from_bytes(&seed))
}

fn load_or_create_odoh_target(config_path: Option<&std::path::Path>) -> Result<TargetKey, String> {
    let target = TargetKey::new(load_or_create_hpke_key(
        config_path,
        "odoh-target.key",
        "Oblivious DoH target",
    )?);
    onetdns_core::info!(event = "odoh.target_key_loaded",
        public_key = %onetdns_core::to_hex(&target.public_key()),
        "Loaded the Oblivious DoH target key"
    );
    Ok(target)
}

fn load_or_create_ohttp_gateway(
    config_path: Option<&std::path::Path>,
) -> Result<GatewayKey, String> {
    let gateway = GatewayKey::new(load_or_create_hpke_key(
        config_path,
        "ohttp-gateway.key",
        "Oblivious HTTP gateway",
    )?);
    onetdns_core::info!(event = "ohttp.gateway_key_loaded",
        public_key = %onetdns_core::to_hex(&gateway.public_key()),
        "Loaded the Oblivious HTTP gateway key"
    );
    Ok(gateway)
}

pub(super) fn open_oblivious(
    cfg: &Config,
    config_path: Option<&std::path::Path>,
) -> Result<ObliviousDoh, String> {
    let target = if cfg.odoh_target {
        Some(load_or_create_odoh_target(config_path)?)
    } else {
        None
    };
    let gateway = if cfg.ohttp_gateway {
        Some(load_or_create_ohttp_gateway(config_path)?)
    } else {
        None
    };
    Ok(ObliviousDoh { target, gateway })
}

#[cfg(test)]
#[path = "../../tests/unit/transport/oblivious.rs"]
mod tests;
