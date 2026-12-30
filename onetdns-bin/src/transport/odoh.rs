//! Oblivious DoH on the DoH listener. As a target it opens queries a proxy relays, resolves them as
//! DoH queries from the proxy, and seals the answers. As a proxy it relays sealed messages to the
//! targets the config allows, and to no others; the OHTTP relay sends through the same
//! `Forwarder`.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::{MutexExt, SnapshotCell, Uptime};
use onetdns_forward::odoh::{OdohError, Relay, RelayError, Relayed, TargetKey};
use onetdns_forward::ohttp::GatewayKey;
use onetdns_http2::{DohAnswer, Oblivious, ObliviousMedia, ObliviousReply};
use onetdns_tls::hpke::PrivateKey;

use super::ohttp::OhttpRelays;
use crate::native::RelayAdmission;
use crate::resolver::upstream::{parse_upstream_url, split_authority};
use onetdns_runtime::observe;

/// A target address is kept at least this long, whatever its TTL, and a failed lookup keeps the
/// old address this long before trying again.
const MIN_TARGET_ADDR_LIFETIME: Duration = Duration::from_secs(60);

/// What a DoH listener serves of Oblivious DoH and Oblivious HTTP.
pub(crate) struct ObliviousDoh {
    pub(crate) target: Option<Arc<OdohTarget>>,
    pub(crate) proxy: Option<OdohProxy>,
    pub(crate) gateway: Option<GatewayKey>,
    pub(crate) ohttp_relays: Option<OhttpRelays>,
}

pub(crate) struct OdohTarget {
    key: TargetKey,
    configs: Vec<u8>,
}

impl OdohTarget {
    pub(crate) fn new(secret: PrivateKey) -> Self {
        let key = TargetKey::new(secret);
        let configs = key.configs();
        Self { key, configs }
    }

    pub(crate) fn public_key(&self) -> [u8; 32] {
        self.key.public_key()
    }
}

/// The targets an ODoH proxy relays to.
pub(crate) struct OdohProxy {
    targets: Vec<Destination>,
    forwarder: Forwarder,
}

impl OdohProxy {
    /// `targets` are URLs config validation accepted. Hostnames are looked up on first use.
    pub(crate) fn new(targets: &[String], lookup: TargetLookup, relay: Relay) -> Self {
        Self {
            targets: targets
                .iter()
                .filter_map(|url| Destination::new(url))
                .collect(),
            forwarder: Forwarder { lookup, relay },
        }
    }

    fn relay(&self, target_host: &str, target_path: &str, message: &[u8]) -> ObliviousReply {
        match self.find(target_host, target_path) {
            Some(target) => self.forwarder.send(target, message, ObliviousMedia::Odoh),
            None => denied(),
        }
    }

    /// `targethost` may carry the port; 443 may be left out.
    fn find(&self, target_host: &str, target_path: &str) -> Option<&Destination> {
        let (host, port) = split_authority(target_host)?;
        let port = port.unwrap_or(443);
        self.targets.iter().find(|target| {
            target.port == port
                && target.host.eq_ignore_ascii_case(host)
                && target.path == target_path
        })
    }
}

/// An ODoH target or OHTTP gateway the config lists.
pub(crate) struct Destination {
    /// Lowercase; an IPv6 address without brackets.
    host: String,
    port: u16,
    path: String,
    server_name: String,
    /// With when it expires; an IP literal never does.
    addr: Mutex<Option<(SocketAddr, Option<Uptime>)>>,
}

impl Destination {
    /// `url` is one config validation accepted.
    pub(crate) fn new(url: &str) -> Option<Self> {
        let parsed = parse_upstream_url(url)?;
        let port = parsed.port.unwrap_or(443);
        let fixed = parsed
            .host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| (SocketAddr::new(ip, port), None));
        Some(Self {
            host: parsed.host.to_ascii_lowercase(),
            port,
            path: parsed.path.clone()?,
            server_name: parsed.server_name(),
            addr: Mutex::new(fixed),
        })
    }
}

/// How a relay finds a target or gateway given by hostname: through `bootstrap`, or while that is
/// empty, the way this server resolves names itself.
#[derive(Clone)]
pub(crate) struct TargetLookup {
    /// The running config, read at each relay, so a reload changing `bootstrap` or
    /// `query_timeout_secs` alone needs no new listener.
    pub(crate) runtime_cfg: Arc<SnapshotCell<Config>>,
    pub(crate) resolver: onetdns_http::HostResolver,
}

/// Sends what an ODoH proxy or OHTTP relay passes on. Connections are shared by every client.
pub(crate) struct Forwarder {
    pub(crate) lookup: TargetLookup,
    pub(crate) relay: Relay,
}

impl Forwarder {
    pub(crate) fn send(
        &self,
        to: &Destination,
        message: &[u8],
        media: ObliviousMedia,
    ) -> ObliviousReply {
        let protocol = match media {
            ObliviousMedia::Odoh => "odoh",
            ObliviousMedia::Ohttp => "ohttp",
        };
        let cfg = self.lookup.runtime_cfg.load();
        let timeout = Duration::from_secs(cfg.query_timeout_secs);
        let Some(addr) = self.address(to, protocol, &cfg) else {
            return ObliviousReply::ProxyError {
                status: "502",
                error: "dns_error",
            };
        };
        match self
            .relay
            .send(addr, &to.server_name, &to.path, message, media, timeout)
        {
            Ok(Relayed::Message(message)) => ObliviousReply::Message(message),
            Ok(Relayed::Status(status)) => ObliviousReply::TargetStatus(status),
            Err(error) => {
                observe::record_error(protocol, "relay", Some(addr), error);
                let status = match error {
                    RelayError::ConnectionTimeout | RelayError::HttpResponseTimeout => "504",
                    _ => "502",
                };
                ObliviousReply::ProxyError {
                    status,
                    error: error.proxy_status(),
                }
            }
        }
    }

    fn address(
        &self,
        to: &Destination,
        protocol: &'static str,
        cfg: &Config,
    ) -> Option<SocketAddr> {
        let cached = *to.addr.lock_recover();
        if let Some((addr, expires)) = cached {
            if expires.is_none_or(|at| Uptime::now() < at) {
                return Some(addr);
            }
        }
        let timeout = Duration::from_secs(cfg.query_timeout_secs);
        let resolved = if cfg.bootstrap.is_empty() {
            (self.lookup.resolver)(&to.host, timeout)
                .ok()
                .and_then(|addresses| addresses.first().copied())
                .map(|ip| (ip, MIN_TARGET_ADDR_LIFETIME))
        } else {
            onetdns_forward::resolve_via_bootstrap(&to.host, &cfg.bootstrap, timeout).map(
                |(ip, ttl)| {
                    let lifetime = Duration::from_secs(ttl.into()).max(MIN_TARGET_ADDR_LIFETIME);
                    (ip, lifetime)
                },
            )
        }
        .map(|(ip, lifetime)| (SocketAddr::new(ip, to.port), lifetime));
        let (addr, lifetime) = match (resolved, cached) {
            (Some(fresh), _) => fresh,
            (None, stale) => {
                observe::record_error(
                    protocol,
                    "target_lookup",
                    None,
                    format_args!("Could not look up {}", to.host),
                );
                (stale?.0, MIN_TARGET_ADDR_LIFETIME)
            }
        };
        *to.addr.lock_recover() = Some((addr, Uptime::now().checked_add(lifetime)));
        Some(addr)
    }
}

/// What a relay answers once the ACL and rate limit decided; `relay` passes the request on.
pub(crate) fn admitted(
    admission: RelayAdmission,
    relay: impl FnOnce() -> ObliviousReply,
) -> ObliviousReply {
    match admission {
        RelayAdmission::Allow => relay(),
        RelayAdmission::Drop => ObliviousReply::Drop,
        RelayAdmission::Deny => denied(),
        RelayAdmission::Throttle => ObliviousReply::Status("429"),
    }
}

fn denied() -> ObliviousReply {
    ObliviousReply::ProxyError {
        status: "403",
        error: "http_request_denied",
    }
}

/// Oblivious DoH on one DoH connection, whose peer is a proxy when this server is the target, and
/// a client when it is the proxy. `resolve` answers a DNS query as the listener answers DoH from
/// that peer; `admit_relay` is the ACL and rate limit check for a relay.
pub(crate) struct ObliviousConn<'a, R, A> {
    pub(crate) service: &'a ObliviousDoh,
    pub(crate) peer: SocketAddr,
    pub(crate) resolve: R,
    pub(crate) admit_relay: A,
}

impl<R, A> Oblivious for ObliviousConn<'_, R, A>
where
    R: Fn(&[u8]) -> Result<Option<DohAnswer>, &'static str>,
    A: Fn() -> RelayAdmission,
{
    fn configs(&self) -> Option<Vec<u8>> {
        self.service
            .target
            .as_ref()
            .map(|target| target.configs.clone())
    }

    fn target(&self, message: &[u8]) -> ObliviousReply {
        let Some(target) = &self.service.target else {
            // Only a proxy here, and the request did not say where to relay.
            return ObliviousReply::ProxyError {
                status: "400",
                error: "http_request_error",
            };
        };
        let opened = match target.key.open_query(message) {
            Ok(opened) => opened,
            Err(error) => {
                observe::record_error("odoh", "open_query", Some(self.peer), error);
                // A client holding an old config learns from 401 to fetch the current one.
                return ObliviousReply::Status(if error == OdohError::UnknownKey {
                    "401"
                } else {
                    "400"
                });
            }
        };
        let response = match refused_unless_query(opened.dns()) {
            Some(refused) => refused,
            None => match (self.resolve)(opened.dns()) {
                Ok(Some(answer)) => answer.body,
                Ok(None) => return ObliviousReply::Unanswered,
                Err(status) => return ObliviousReply::Status(status),
            },
        };
        match opened.seal_response(&response) {
            Ok(sealed) => ObliviousReply::Message(sealed),
            Err(error) => {
                observe::record_error("odoh", "seal_response", Some(self.peer), error);
                ObliviousReply::Status("502")
            }
        }
    }

    fn proxy(&self, target_host: &str, target_path: &str, message: &[u8]) -> ObliviousReply {
        let Some(proxy) = &self.service.proxy else {
            return denied();
        };
        admitted((self.admit_relay)(), || {
            proxy.relay(target_host, target_path, message)
        })
    }
}

/// An ODoH proxy's or OHTTP relay's address stands for every client behind it, so a request
/// authorized by source address, such as UPDATE, NOTIFY or a zone transfer, is refused rather than
/// granted to all of them.
pub(crate) fn refused_unless_query(dns: &[u8]) -> Option<Vec<u8>> {
    const IXFR: u16 = 251;
    const AXFR: u16 = 252;
    let request = onetdns_proto::Message::parse(dns).ok()?;
    let transfer = request
        .questions
        .iter()
        .any(|question| matches!(question.qtype.0, IXFR | AXFR));
    if request.header.response || (request.header.opcode == 0 && !transfer) {
        return None;
    }
    crate::native::error_resp(&request, onetdns_proto::ResponseCode::Refused)
        .try_encode()
        .ok()
}

#[cfg(test)]
#[path = "../../tests/unit/transport/odoh.rs"]
mod tests;
