use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use onetdns_config::Config;
use onetdns_control::Action;
use onetdns_core::{AclDecision, RateDecision, RateLimiter, Snapshot};
use onetdns_forward::reactor::{RelayError, RelayRequest, RelayServer, Relayed};
use onetdns_http2::{AppResponse, HttpReply, ObliviousMedia};
use onetdns_proto::{Message, Name, RecordType};
use onetdns_resolver::answer::answer_ips;
use onetdns_resolver::chain::Chain;
use onetdns_resolver::net::{self, aside, LaneNet};
use onetdns_resolver::trace::Trace;
use onetdns_resolver::upstream::{parse_upstream_url, split_authority};
use onetdns_runtime::observe::record_error;
use onetdns_runtime::{RelayTo, RequestCtx};
use onetdns_tls::TrustStore;

use crate::observe::{note_dropped, note_rejection};
use crate::{NativeFeatures, NativeServer};

#[derive(Default)]
pub struct Relays {
    targets: Vec<Arc<Destination>>,
    gateways: Vec<(String, Arc<Destination>)>,
    timeout: Duration,
}

pub(super) struct Destination {
    /// Lowercase; an IPv6 address without brackets.
    host: String,
    port: u16,
    address: Address,
    server: Arc<RelayServer>,
}

enum Address {
    Fixed(IpAddr),
    Of(Name),
}

impl Relays {
    pub fn new<'t>(cfg: &Config, trust: impl Fn() -> &'t Arc<TrustStore>) -> Self {
        let targets = cfg.odoh_proxy_targets.iter();
        let mut targets: Vec<_> = targets
            .filter_map(|url| Destination::new(url, ObliviousMedia::Odoh, trust()))
            .collect();
        targets.sort_by(|a, b| a.key().cmp(&b.key()));
        targets.dedup_by(|later, first| later.key() == first.key());
        let gateways = cfg.ohttp_relays.iter();
        let mut gateways: Vec<_> = gateways
            .filter_map(|relay| {
                let gateway = Destination::new(&relay.gateway, ObliviousMedia::Ohttp, trust())?;
                Some((relay.path.clone(), gateway))
            })
            .collect();
        gateways.sort_by(|(a, _), (b, _)| a.cmp(b));
        Self {
            targets,
            gateways,
            timeout: Duration::from_secs(cfg.query_timeout_secs),
        }
    }

    pub fn proxies_odoh(&self) -> bool {
        !self.targets.is_empty()
    }

    pub fn relays_ohttp(&self) -> bool {
        !self.gateways.is_empty()
    }

    pub fn takes(&self, path: &[u8]) -> bool {
        self.gateway(path).is_some()
    }

    pub(super) fn find(&self, to: RelayTo<'_>) -> Result<&Arc<Destination>, AppResponse<'static>> {
        match to {
            RelayTo::Target { host, path } => self.target(host, path).ok_or_else(denied),
            RelayTo::GatewayOf { relay } => self.gateway(relay).ok_or(AppResponse::Status("404")),
        }
    }

    /// `host` may carry the port; 443 may be left out.
    fn target(&self, host: &str, path: &str) -> Option<&Arc<Destination>> {
        let (host, port) = split_authority(host)?;
        let port = port.unwrap_or(443);
        let found = self.targets.binary_search_by(|target| {
            let asked = host.bytes().map(|byte| byte.to_ascii_lowercase());
            let (host, at, resource) = target.key();
            let by_host = host.bytes().cmp(asked);
            by_host.then_with(|| (at, resource).cmp(&(port, path)))
        });
        Some(&self.targets[found.ok()?])
    }

    fn gateway(&self, relay: &[u8]) -> Option<&Arc<Destination>> {
        let gateways = &self.gateways;
        let found = gateways.binary_search_by(|(path, _)| path.as_bytes().cmp(relay));
        Some(&gateways[found.ok()?].1)
    }
}

impl Destination {
    fn new(url: &str, media: ObliviousMedia, trust: &Arc<TrustStore>) -> Option<Arc<Self>> {
        let parsed = parse_upstream_url(url)?;
        let host = parsed.host.to_ascii_lowercase();
        let address = match host.parse() {
            Ok(ip) => Address::Fixed(ip),
            Err(_) => Address::Of(Name::from_str(&host).ok()?),
        };
        let path = parsed.path.clone()?;
        let server = RelayServer::new(parsed.server_name(), path, media, trust.clone());
        Some(Arc::new(Self {
            host,
            port: parsed.port.unwrap_or(443),
            address,
            server: Arc::new(server),
        }))
    }

    fn key(&self) -> (&str, u16, &str) {
        (&self.host, self.port, self.server.path())
    }

    async fn find(&self, net: &LaneNet<'_>, chain: &Chain) -> Option<SocketAddr> {
        let ip = match &self.address {
            Address::Fixed(ip) => *ip,
            Address::Of(name) => aside(|| look_up(net, chain, name)).await?,
        };
        Some(SocketAddr::new(ip, self.port))
    }

    async fn ask(
        &self,
        net: &LaneNet<'_>,
        features: &NativeFeatures,
        message: Vec<u8>,
    ) -> HttpReply<'static> {
        let media = self.server.media();
        let protocol = match media {
            ObliviousMedia::Odoh => "odoh",
            ObliviousMedia::Ohttp => "ohttp",
        };
        let Some(addr) = self.find(net, features.chains.default_chain()).await else {
            let host = &self.host;
            record_error(
                protocol,
                "target_lookup",
                None,
                format_args!("Could not look up {host}"),
            );
            return HttpReply::proxy_error("502", "dns_error");
        };
        let request = RelayRequest {
            to: self.server.clone(),
            addr,
            message,
            timeout: features.relays.timeout,
        };
        match net.relay(&Arc::new(request)).await {
            Ok(Relayed::Message(message)) => HttpReply::sealed(media, message),
            Ok(Relayed::Status(status)) => HttpReply::received_status(status),
            Err(error) => {
                record_error(protocol, "relay", Some(addr), error);
                let status = match error {
                    RelayError::ConnectionTimeout | RelayError::HttpResponseTimeout => "504",
                    _ => "502",
                };
                HttpReply::proxy_error(status, error.proxy_status())
            }
        }
    }
}

/// The lowest address each time, so the queries to one target share their connections.
async fn look_up(net: &LaneNet<'_>, chain: &Chain, name: &Name) -> Option<IpAddr> {
    let cx = net::Cx {
        net,
        trace: &Trace::default(),
    };
    for qtype in [RecordType::A, RecordType::AAAA] {
        let query = Message::query(0, name.clone(), qtype);
        let found = chain.cached().resolve(&cx, &query).await;
        if let Some(ip) = answer_ips(&found.into_response()?.answers).min() {
            return Some(ip);
        }
    }
    None
}

pub(super) async fn relay(
    net: Rc<LaneNet<'_>>,
    features: Snapshot<NativeFeatures>,
    to: Arc<Destination>,
    message: Vec<u8>,
) {
    let reply = to.ask(&net, &features, message).await;
    AppResponse::Http(reply).write_http1(&mut net.out.borrow_mut().buf);
}

fn denied() -> AppResponse<'static> {
    AppResponse::Http(HttpReply::proxy_error("403", "http_request_denied"))
}

impl NativeServer {
    /// The query inside is sealed, so nothing else applies.
    pub(super) fn admit_relay(
        &self,
        features: &NativeFeatures,
        ctx: &RequestCtx<'_>,
    ) -> Result<(), AppResponse<'static>> {
        let client = self.identify(ctx, None);
        match features.admission.acl.check(&client) {
            AclDecision::Drop(reason) => {
                note_dropped(client.source_ip, reason);
                return Err(AppResponse::Reset);
            }
            AclDecision::Deny => {
                note_rejection(Action::Denied, &client);
                return Err(denied());
            }
            AclDecision::Allow => {}
        }
        if features.admission.limiters.check(&client) == RateDecision::Throttle {
            note_rejection(Action::Throttled, &client);
            return Err(AppResponse::Status("429"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/relay.rs"]
mod tests;
