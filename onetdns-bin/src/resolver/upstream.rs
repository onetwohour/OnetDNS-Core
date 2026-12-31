pub(crate) mod stats;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use onetdns_config::{Config, UpstreamStrategy};
use onetdns_forward::{Endpoint, Socks5Proxy, Transport, Upstream};

use super::chain::{Backend, Chain};
use crate::native;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamRoute {
    Direct {
        bootstrap: Vec<IpAddr>,
        timeout: Duration,
    },
    /// The proxy gets host names as written, so this server never looks them up.
    Socks5(Arc<Socks5Proxy>),
}

impl UpstreamRoute {
    pub fn direct(cfg: &Config) -> Self {
        UpstreamRoute::Direct {
            bootstrap: cfg.bootstrap.clone(),
            timeout: Duration::from_secs(cfg.query_timeout_secs),
        }
    }

    pub fn forwarding(cfg: &Config) -> Self {
        let Some(addr) = cfg.upstream_proxy else {
            return Self::direct(cfg);
        };
        let mut proxy = Socks5Proxy::new(addr);
        if let (Some(username), Some(password)) =
            (&cfg.upstream_proxy_username, &cfg.upstream_proxy_password)
        {
            proxy = proxy.with_credentials(username.clone(), password.clone());
        }
        UpstreamRoute::Socks5(Arc::new(proxy))
    }
}

/// After resolving, as a name can hide this server.
pub fn ensure_not_listener(
    upstreams: &[Upstream],
    listeners: &[SocketAddr],
    label: &str,
) -> Result<(), String> {
    let endpoints = upstreams.iter().flat_map(|upstream| {
        let direct = match upstream.endpoint {
            Endpoint::Direct(addr) => Some(addr),
            Endpoint::Socks5 { .. } => None,
        };
        let target = match &upstream.transport {
            Transport::Odoh { target_addr, .. } | Transport::Ohttp { target_addr, .. } => {
                Some(*target_addr)
            }
            _ => None,
        };
        direct.into_iter().chain(target)
    });
    for addr in endpoints {
        if points_at_listener(addr, listeners) {
            return Err(format!(
                "{label}={addr} points to this server's own DNS listening address after the initial lookup, which would create a query loop"
            ));
        }
    }
    Ok(())
}

/// A listener on the unspecified address answers at every address of this machine.
pub(crate) fn points_at_listener(target: SocketAddr, listeners: &[SocketAddr]) -> bool {
    listeners.iter().any(|listener| {
        onetdns_config::dns_endpoint_conflicts(*listener, target)
            || listener.port() == target.port()
                && listener.ip().is_unspecified()
                && (listener.is_ipv6() || listener.is_ipv4() == target.is_ipv4())
                && is_local_ip(target.ip())
    })
}

pub(crate) fn is_local_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    onetdns_core::udp::connect(SocketAddr::new(ip, 9))
        .and_then(|socket| socket.local_addr())
        .is_ok_and(|local| local.ip() == ip)
}

pub fn native_upstreams(plain: &[IpAddr], urls: &[String], route: &UpstreamRoute) -> Vec<Upstream> {
    let mut out: Vec<Upstream> = match route {
        UpstreamRoute::Direct { .. } => plain
            .iter()
            .map(|ip| Upstream::udp(SocketAddr::new(*ip, 53)))
            .collect(),
        UpstreamRoute::Socks5(_) => Vec::new(),
    };
    for u in urls {
        match parse_native_upstream(u, route) {
            Some(up) => out.push(up),
            None => {
                onetdns_core::warn!(event = "upstream.parse_failed", url = %u, "Could not resolve an upstream DNS server's address; skipping that server")
            }
        }
    }
    out
}

pub fn servers_to_upstreams(servers: &[String], route: &UpstreamRoute) -> Vec<Upstream> {
    let mut out = Vec::new();
    for s in servers {
        let s = s.trim();
        if let (Ok(ip), UpstreamRoute::Direct { .. }) = (s.parse::<IpAddr>(), route) {
            out.push(Upstream::udp(SocketAddr::new(ip, 53)));
        } else if let Some(up) = parse_native_upstream(s, route) {
            out.push(up);
        } else {
            onetdns_core::warn!(event = "upstream.fallback_parse_failed", server = %s, "Could not resolve a stub or fallback upstream DNS server's address; skipping that server");
        }
    }
    out
}

pub fn url_uses_hostname(url: &str) -> bool {
    if url.trim().starts_with("sdns://") {
        return false;
    }
    let is_name = |host: &str| !host.is_empty() && host.parse::<IpAddr>().is_err();
    let Some(parsed) = parse_upstream_url(url) else {
        return false;
    };
    is_name(parsed.host)
        || matches!(parsed.scheme.as_str(), "odoh" | "ohttp")
            && parsed
                .path
                .as_deref()
                .and_then(onetdns_config::parse_oblivious_upstream_path)
                .and_then(|odoh| split_authority(odoh.target_host))
                .is_some_and(|(host, _)| is_name(host))
}

/// Without a scheme it is plain DNS.
pub(crate) struct UpstreamUrl<'a> {
    pub(crate) scheme: String,
    pub(crate) host: &'a str,
    pub(crate) port: Option<u16>,
    pub(crate) path: Option<String>,
    pub(crate) sni: Option<String>,
}

impl UpstreamUrl<'_> {
    pub(crate) fn server_name(&self) -> String {
        self.sni.clone().unwrap_or_else(|| self.host.to_string())
    }
}

fn parse_native_upstream(url: &str, route: &UpstreamRoute) -> Option<Upstream> {
    let url = url.trim();
    if url.starts_with("sdns://") {
        if matches!(route, UpstreamRoute::Socks5(_)) {
            return None;
        }
        let stamp = onetdns_config::stamp::dnscrypt_upstream(url)?;
        return Some(Upstream::dnscrypt(
            stamp.addr,
            stamp.provider_name,
            stamp.public_key,
            stamp.relay,
        ));
    }
    let parsed = parse_upstream_url(url)?;
    let port = parsed.port;
    let sni = || parsed.server_name();
    let doh_path = || {
        parsed
            .path
            .clone()
            .unwrap_or_else(|| "/dns-query".to_string())
    };
    let (bootstrap, timeout) = match route {
        UpstreamRoute::Direct { bootstrap, timeout } => (bootstrap, *timeout),
        UpstreamRoute::Socks5(proxy) => {
            return match parsed.scheme.as_str() {
                "tls" => Some(Upstream::dot_via(
                    Arc::clone(proxy),
                    parsed.host,
                    port.unwrap_or(853),
                    sni(),
                )),
                "https" => Some(Upstream::doh_via(
                    Arc::clone(proxy),
                    parsed.host,
                    port.unwrap_or(443),
                    sni(),
                    doh_path(),
                )),
                _ => None,
            };
        }
    };
    let ip = resolve_host(parsed.host, bootstrap, timeout)?;
    match parsed.scheme.as_str() {
        "udp" => Some(Upstream::udp(SocketAddr::new(ip, port.unwrap_or(53)))),
        "tcp" => Some(Upstream::tcp(SocketAddr::new(ip, port.unwrap_or(53)))),
        "tls" => Some(Upstream::dot(
            SocketAddr::new(ip, port.unwrap_or(853)),
            sni(),
        )),
        "https" => Some(Upstream::doh(
            SocketAddr::new(ip, port.unwrap_or(443)),
            sni(),
            doh_path(),
        )),
        "quic" => Some(Upstream::doq(
            SocketAddr::new(ip, port.unwrap_or(853)),
            sni(),
        )),
        "h3" => Some(Upstream::doh3(
            SocketAddr::new(ip, port.unwrap_or(443)),
            sni(),
            doh_path(),
        )),
        "odoh" => {
            let odoh = onetdns_config::parse_oblivious_upstream_path(parsed.path.as_deref()?)?;
            let (target_name, target_port) = split_authority(odoh.target_host)?;
            let target_ip = resolve_host(target_name, bootstrap, timeout)?;
            Some(Upstream::odoh(
                SocketAddr::new(ip, port.unwrap_or(443)),
                sni(),
                onetdns_forward::odoh::proxy_request_path(
                    odoh.relay_path,
                    odoh.target_host,
                    odoh.target_path,
                ),
                target_name,
                SocketAddr::new(target_ip, target_port.unwrap_or(443)),
            ))
        }
        "ohttp" => {
            let ohttp = onetdns_config::parse_oblivious_upstream_path(parsed.path.as_deref()?)?;
            let (target_name, target_port) = split_authority(ohttp.target_host)?;
            let target_ip = resolve_host(target_name, bootstrap, timeout)?;
            Some(Upstream::ohttp(
                SocketAddr::new(ip, port.unwrap_or(443)),
                sni(),
                ohttp.relay_path,
                ohttp.target_host,
                ohttp.target_path,
                target_name,
                SocketAddr::new(target_ip, target_port.unwrap_or(443)),
            ))
        }
        _ => None,
    }
}

pub(crate) fn split_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    let port = |raw: &str| raw.parse::<u16>().ok().filter(|port| *port != 0);
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, rest) = bracketed.split_once(']')?;
        return match rest {
            "" => Some((host, None)),
            rest => Some((host, Some(port(rest.strip_prefix(':')?)?))),
        };
    }
    match authority.split_once(':') {
        Some((host, raw)) if !raw.contains(':') => Some((host, Some(port(raw)?))),
        _ => Some((authority, None)),
    }
}

pub(crate) fn parse_upstream_url(url: &str) -> Option<UpstreamUrl<'_>> {
    let url = url.trim();
    if url.is_empty() || url.chars().any(char::is_control) {
        return None;
    }
    let (scheme, rest) = match url.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("udp".to_string(), url),
    };

    let (rest, sni) = match rest.split_once('#') {
        Some((r, s)) if !s.trim().is_empty() => (r, Some(s.trim().to_string())),
        Some(_) => return None,
        None => (rest, None),
    };
    let (hostport, path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, Some(format!("/{p}"))),
        None => (rest, None),
    };
    let (host, port) = split_authority(hostport)?;
    if host.trim().is_empty() {
        return None;
    }
    Some(UpstreamUrl {
        scheme,
        host,
        port,
        path,
        sni,
    })
}

fn resolve_host(host: &str, bootstrap: &[IpAddr], timeout: Duration) -> Option<IpAddr> {
    let resolved = resolve_host_via_bootstrap(host, bootstrap, timeout);
    if resolved.is_none() && host.parse::<IpAddr>().is_err() {
        if bootstrap.is_empty() {
            onetdns_core::warn!(event = "forward.bootstrap_required", %host, "Upstream DNS servers given by hostname need a bootstrap setting");
        } else {
            onetdns_core::warn!(event = "forward.bootstrap_lookup_failed", %host, servers = bootstrap.len(), "Could not resolve the upstream DNS server name through the bootstrap servers");
        }
    }
    resolved
}

/// Never asks this server, which would be circular.
pub fn resolve_host_via_bootstrap(
    host: &str,
    bootstrap: &[IpAddr],
    timeout: Duration,
) -> Option<IpAddr> {
    host.parse::<IpAddr>().ok().or_else(|| {
        (!bootstrap.is_empty())
            .then(|| onetdns_forward::resolve_via_bootstrap(host, bootstrap, timeout))
            .flatten()
            .map(|(address, _ttl)| address)
    })
}

pub(crate) fn dns_listeners(cfg: &Config) -> Vec<SocketAddr> {
    cfg.listen
        .iter()
        .chain(cfg.listen_dot.iter())
        .chain(cfg.listen_doh.iter())
        .chain(cfg.listen_doq.iter())
        .chain(cfg.listen_doh3.iter())
        .chain(cfg.listen_dnscrypt.iter())
        .copied()
        .collect()
}

fn ensure_upstreams_not_self(
    cfg: &Config,
    upstreams: &[Upstream],
    label: &str,
) -> Result<(), String> {
    ensure_not_listener(upstreams, &dns_listeners(cfg), label)
}

pub(crate) fn ensure_resolution_sources_not_self(cfg: &Config) -> Result<(), String> {
    for (label, addresses) in [
        ("bootstrap", cfg.bootstrap.as_slice()),
        ("root_hints", cfg.root_hints.as_slice()),
        ("upstreams", cfg.upstreams.as_slice()),
    ] {
        let upstreams: Vec<_> = addresses
            .iter()
            .map(|ip| Upstream::udp(SocketAddr::new(*ip, 53)))
            .collect();
        ensure_upstreams_not_self(cfg, &upstreams, label)?;
    }
    Ok(())
}

/// In list order, so a client's upstreams and policy come from one profile.
pub(crate) fn build_client_upstream_routes(
    cfg: &Config,
    timeout: Duration,
    chain: impl Fn(Backend, String) -> Result<Chain, String>,
) -> Result<Vec<native::ClientUpstream>, String> {
    let mut routes = Vec::new();
    let route = UpstreamRoute::forwarding(cfg);
    for c in cfg.routing_clients() {
        let ids = c.matched_ids().map(String::from).collect();
        let nets = c.ids.clone();
        if c.upstreams.is_empty() {
            routes.push(native::ClientUpstream {
                nets,
                ids,
                chain: None,
            });
            continue;
        }
        let ups = servers_to_upstreams(&c.upstreams, &route);
        if ups.is_empty() {
            return Err(format!(
                "Client '{}' has no usable dedicated upstream DNS servers",
                c.name
            ));
        }
        ensure_upstreams_not_self(
            cfg,
            &ups,
            &format!("dedicated upstream DNS servers for client '{}'", c.name),
        )?;
        let fwd = onetdns_forward::Forwarder::with_upstreams(ups, timeout)
            .with_strategy(forward_strategy(cfg.upstream_strategy))
            .with_parallel_limit(cfg.upstream_concurrency);
        let mut upstreams = c.upstreams.clone();
        upstreams.sort_unstable();
        upstreams.dedup();
        routes.push(native::ClientUpstream {
            nets,
            ids,
            chain: Some(chain(Backend::One(fwd.into()), upstreams.join(","))?),
        });
    }
    Ok(routes)
}

pub(crate) fn build_forward_backend(
    cfg: &Config,
    previous: Option<&onetdns_forward::ForwardStats>,
) -> Result<
    (
        Arc<onetdns_forward::Forwarder>,
        onetdns_forward::ForwardStats,
    ),
    String,
> {
    ensure_resolution_sources_not_self(cfg)?;
    let upstreams = native_upstreams(
        &cfg.upstreams,
        &cfg.upstream_urls,
        &UpstreamRoute::forwarding(cfg),
    );
    if upstreams.is_empty() {
        let configured = cfg.upstreams.len() + cfg.upstream_urls.len();
        if configured > 0 {
            let has_hostname = cfg.upstream_urls.iter().any(|u| url_uses_hostname(u));
            let hint = if cfg.upstream_proxy.is_some() {
                " (only tls:// and https:// upstream DNS servers can go through `upstream_proxy`)"
            } else if has_hostname && cfg.bootstrap.is_empty() {
                " (upstream DNS servers given by host name need bootstrap, or give an IP address together with the TLS server name, for example h3://1.1.1.1/dns-query#cloudflare-dns.com)"
            } else if has_hostname {
                " (could not resolve the upstream DNS server host name; check that `bootstrap` is reachable, or give an IP address together with the TLS server name, for example h3://1.1.1.1/dns-query#cloudflare-dns.com)"
            } else {
                " (check the upstream DNS server address format)"
            };
            return Err(format!(
                "None of the {configured} configured upstream DNS servers could be resolved{hint}"
            ));
        }
        return Err(
            "Forwarding and split resolution need at least one upstream DNS server".to_string(),
        );
    }
    ensure_upstreams_not_self(cfg, &upstreams, "upstreams")?;
    let mut forwarder = onetdns_forward::Forwarder::with_upstreams(
        upstreams,
        Duration::from_secs(cfg.query_timeout_secs),
    )
    .with_strategy(forward_strategy(cfg.upstream_strategy))
    .with_parallel_limit(cfg.upstream_concurrency);
    if let Some(previous) = previous {
        forwarder = forwarder.with_stats_of(previous);
    }
    let stats = forwarder.stats_handle();
    Ok((Arc::new(forwarder), stats))
}

pub(crate) fn forward_strategy(s: UpstreamStrategy) -> onetdns_forward::Strategy {
    match s {
        UpstreamStrategy::RoundRobin => onetdns_forward::Strategy::RoundRobin,
        UpstreamStrategy::Parallel => onetdns_forward::Strategy::Parallel,

        UpstreamStrategy::QueryStatistics => onetdns_forward::Strategy::QueryStatistics,
        UpstreamStrategy::UserOrder => onetdns_forward::Strategy::Sequential,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/resolver/upstream.rs"]
mod tests;
