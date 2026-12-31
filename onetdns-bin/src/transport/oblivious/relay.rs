use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::{MutexExt, SnapshotCell, Uptime};
use onetdns_forward::odoh::{Relay, RelayError, Relayed};
use onetdns_http2::{HttpReply, ObliviousMedia};
use onetdns_runtime::observe;

use crate::resolver::upstream::parse_upstream_url;

const SHORTEST_TTL: Duration = Duration::from_secs(1);

pub(crate) struct Destination {
    /// Lowercase; an IPv6 address without brackets.
    host: String,
    port: u16,
    path: String,
    server_name: String,
    /// An IP literal never expires.
    addr: Mutex<Option<(SocketAddr, Option<Uptime>)>>,
}

impl Destination {
    pub(crate) fn new(url: &str) -> Option<Arc<Self>> {
        let parsed = parse_upstream_url(url)?;
        let port = parsed.port.unwrap_or(443);
        let fixed = parsed
            .host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| (SocketAddr::new(ip, port), None));
        Some(Arc::new(Self {
            host: parsed.host.to_ascii_lowercase(),
            port,
            path: parsed.path.clone()?,
            server_name: parsed.server_name(),
            addr: Mutex::new(fixed),
        }))
    }

    pub(super) fn is(&self, host: &str, port: u16, path: &str) -> bool {
        self.port == port && self.host.eq_ignore_ascii_case(host) && self.path == path
    }
}

#[derive(Clone)]
pub(crate) struct TargetLookup {
    /// Read at each relay, so a changed `bootstrap` needs no new listener.
    pub(crate) runtime_cfg: Arc<SnapshotCell<Config>>,
    pub(crate) resolver: onetdns_http::HostResolver,
}

pub(crate) struct Forwarder {
    pub(crate) lookup: TargetLookup,
    pub(crate) relay: Relay,
}

impl Forwarder {
    pub(crate) fn send(
        &self,
        to: &Destination,
        media: ObliviousMedia,
        message: &[u8],
    ) -> HttpReply {
        let protocol = match media {
            ObliviousMedia::Odoh => "odoh",
            ObliviousMedia::Ohttp => "ohttp",
        };
        let cfg = self.lookup.runtime_cfg.load();
        let timeout = Duration::from_secs(cfg.query_timeout_secs);
        let Some(addr) = self.address(to, protocol, &cfg) else {
            return HttpReply::proxy_error("502", "dns_error");
        };
        match self
            .relay
            .send(addr, &to.server_name, &to.path, message, media, timeout)
        {
            Ok(Relayed::Message(message)) => HttpReply::sealed(media, message),
            Ok(Relayed::Status(status)) => HttpReply::received_status(status),
            Err(error) => {
                observe::record_error(protocol, "relay", Some(addr), error);
                let status = match error {
                    RelayError::ConnectionTimeout | RelayError::HttpResponseTimeout => "504",
                    _ => "502",
                };
                HttpReply::proxy_error(status, error.proxy_status())
            }
        }
    }

    fn address(
        &self,
        to: &Destination,
        protocol: &'static str,
        cfg: &Config,
    ) -> Option<SocketAddr> {
        let timeout = Duration::from_secs(cfg.query_timeout_secs);
        let mut known = to.addr.lock_recover();
        if let Some((addr, expires)) = &mut *known {
            let now = Uptime::now();
            if expires.is_none_or(|at| now < at) {
                return Some(*addr);
            }
            *expires = now.checked_add(timeout);
        }
        let stale = known.map(|(addr, _)| addr);
        drop(known);
        let resolved = if cfg.bootstrap.is_empty() {
            (self.lookup.resolver)(&to.host, timeout)
                .ok()
                .and_then(|addresses| addresses.first().copied())
                .map(|ip| (ip, SHORTEST_TTL))
        } else {
            onetdns_forward::resolve_via_bootstrap(&to.host, &cfg.bootstrap, timeout)
                .map(|(ip, ttl)| (ip, Duration::from_secs(ttl.into()).max(SHORTEST_TTL)))
        };
        let Some((ip, lifetime)) = resolved else {
            observe::record_error(
                protocol,
                "target_lookup",
                None,
                format_args!("Could not look up {}", to.host),
            );
            return stale;
        };
        let addr = SocketAddr::new(ip, to.port);
        *to.addr.lock_recover() = Some((addr, Uptime::now().checked_add(lifetime)));
        Some(addr)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/transport/oblivious/relay.rs"]
mod tests;
