//! Upstream keys: where queries are forwarded, through which proxy, and how upstream URLs are read.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::choices::BackendKind;
use super::entries::ClientConfig;
use super::formats::{valid_dns_name, valid_doh_path};
use super::load::ConfigError;
use crate::keys::Config;

/// Every upstream adds work per query.
const MAX_UPSTREAMS_PER_RESOLVER: usize = 256;

/// DNS-over-HTTP/3 servers used when no upstream is configured. Some networks intercept plain
/// UDP 53 and answer from their own resolver; encrypted transport on 443 cannot be intercepted
/// and the certificate proves the peer. Addresses are IP literals with a certificate name, so no
/// bootstrap is needed.
pub(crate) const DEFAULT_UPSTREAM_URLS: [&str; 2] = [
    "h3://1.1.1.1/dns-query#cloudflare-dns.com",
    "h3://1.0.0.1/dns-query#cloudflare-dns.com",
];

/// Hides the password and keeps the user and address, which diagnostics need. An '@' left over
/// when no credentials split off, as in `user:pa/ss@host`, may follow a password, so then nothing
/// is shown.
pub fn redact_url_credentials(input: &str) -> String {
    let Some((scheme, rest)) = input.split_once("://") else {
        return "<redacted-url>".to_string();
    };
    match onetdns_core::split_url_credentials(rest) {
        (Some(credentials), address) => match credentials.split_once(':') {
            Some((user, _)) => format!("{scheme}://{user}:***@{address}"),
            None => input.to_string(),
        },
        (None, _) if rest.contains('@') => "<redacted-url>".to_string(),
        (None, _) => input.to_string(),
    }
}

impl Config {
    /// The profiles that decide where clients' queries go. A client uses the first profile it
    /// matches, and one without `upstreams` sends it to the server's upstreams, so a profile after
    /// the last one with upstreams of its own changes no client's route.
    pub fn routing_clients(&self) -> &[ClientConfig] {
        let end = self
            .clients
            .iter()
            .rposition(|client| !client.upstreams.is_empty())
            .map_or(0, |last| last + 1);
        &self.clients[..end]
    }

    /// A forwarding upstream the proxy cannot carry is refused rather than sent around it, since
    /// the proxy is there to hide where queries go.
    fn check_upstream_proxy(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        let invalid = |message: String| Err(ConfigError::Invalid(message));
        let username = self.upstream_proxy_username.as_deref();
        let password = self.upstream_proxy_password.as_deref();
        if username.is_some() != password.is_some() {
            return invalid(
                "Set `upstream_proxy_username` and `upstream_proxy_password` together".into(),
            );
        }
        for (key, value) in [
            ("upstream_proxy_username", username),
            ("upstream_proxy_password", password),
        ] {
            if value.is_some_and(|value| !(1..=255).contains(&value.len())) {
                return invalid(format!(
                    "`{key}` must be 1 to 255 bytes, the most SOCKS5 can carry"
                ));
            }
        }
        if self.upstream_proxy.is_none() {
            if username.is_some() {
                soft.push("`upstream_proxy_username` and `upstream_proxy_password` are used only with `upstream_proxy`, which is not set".into());
            }
            return Ok(());
        }
        if self.backend == BackendKind::Recurse {
            return invalid("`upstream_proxy` carries forwarded queries, but `backend = \"recurse\"` does not forward, so queries would leave without the proxy; remove `upstream_proxy` or use the forward backend".into());
        }
        if !self.upstreams.is_empty() {
            return invalid("`upstream_proxy` carries only tls:// and https:// upstreams, and `upstreams` lists plain DNS servers, which would bypass the proxy; list the servers in `upstream_urls` as tls:// or https://".into());
        }
        let urls = self
            .upstream_urls
            .iter()
            .map(|url| ("upstream_urls".to_string(), url))
            .chain(
                self.fallback_upstreams
                    .iter()
                    .map(|url| ("fallback_upstreams".to_string(), url)),
            )
            .chain(self.clients.iter().flat_map(|client| {
                client
                    .upstreams
                    .iter()
                    .map(|url| (format!("upstreams of client '{}'", client.name), url))
            }));
        for (label, url) in urls {
            let scheme = url
                .trim()
                .split_once("://")
                .map(|(scheme, _)| scheme.to_ascii_lowercase());
            match scheme.as_deref() {
                Some("tls" | "https") => {}
                Some("sdns") => {
                    return invalid(format!(
                        "{label} has a DNSCrypt server, but DNSCrypt runs over UDP and cannot go through `upstream_proxy`; use tls:// or https://"
                    ));
                }
                Some("odoh" | "ohttp") => {
                    return invalid(format!(
                        "{label} has {url}, but Oblivious DoH and Oblivious HTTP upstreams cannot go through `upstream_proxy`; use tls:// or https://"
                    ));
                }
                Some("quic" | "h3") => {
                    return invalid(format!(
                        "{label} has {url}, but QUIC cannot go through `upstream_proxy`: SOCKS5 carries only TCP, and proxying QUIC over HTTP/3 (CONNECT-UDP) is not supported; use tls:// or https://"
                    ));
                }
                _ => {
                    return invalid(format!(
                        "{label} has {url}, which is plain DNS and cannot go through `upstream_proxy`; use tls:// or https://"
                    ));
                }
            }
        }
        if self.backend == BackendKind::Split {
            soft.push("With `backend = \"split\"`, names resolved by recursion are looked up directly from this server, not through `upstream_proxy`".into());
        }
        if self.tls_revocation != "off" {
            soft.push("Certificate revocation checks set by `tls_revocation` connect to OCSP and CRL servers directly, not through `upstream_proxy`, which shows those servers which upstream certificates this server checks".into());
        }
        Ok(())
    }

    #[expect(clippy::too_many_lines)]
    pub(super) fn check_upstream(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if matches!(self.backend, BackendKind::Forward | BackendKind::Split)
            && self.upstreams.is_empty()
            && self.upstream_urls.is_empty()
        {
            return Err(ConfigError::Invalid(
                "Queries are set to be forwarded to upstream DNS servers, but no server address is set; add at least one to `upstreams` or `upstream_urls`".into(),
            ));
        }
        self.check_upstream_proxy(soft)?;
        if self.mixes_plain_and_encrypted_upstreams() {
            soft.push(
                "Both encrypted and plain upstream DNS servers are set. Upstreams are chosen by round-trip time, so the plain ones almost always win and most queries actually leave unencrypted. To use encryption only, empty `upstreams` and remove the `udp://` and `tcp://` entries from `upstream_urls`"
                    .into(),
            );
        }

        let reject_upstream_count = |label: &str, count: usize| -> Result<(), ConfigError> {
            if count > MAX_UPSTREAMS_PER_RESOLVER {
                return Err(ConfigError::Invalid(format!(
                    "{label} can have at most {MAX_UPSTREAMS_PER_RESOLVER} upstream DNS servers; {count} are set"
                )));
            }
            Ok(())
        };
        reject_upstream_count(
            "default forwarding path",
            self.upstreams
                .len()
                .saturating_add(self.upstream_urls.len()),
        )?;
        reject_upstream_count(
            "fallback forwarding path used when the default path fails",
            self.fallback_upstreams.len(),
        )?;
        reject_upstream_count(
            "address lookup path for encrypted DNS servers",
            self.bootstrap.len(),
        )?;
        reject_upstream_count("root DNS server list", self.root_hints.len())?;
        for zone in &self.stub_zones {
            reject_upstream_count(&format!("stub zone '{}'", zone.suffix), zone.servers.len())?;
        }
        for client in &self.clients {
            reject_upstream_count(
                &format!("dedicated forwarding path of client '{}'", client.name),
                client.upstreams.len(),
            )?;
        }
        if let Some(z) = self.stub_zones.iter().find(|z| z.servers.is_empty()) {
            return Err(ConfigError::Invalid(format!(
                "Add at least one DNS server to the `servers` list of stub zone '{}'",
                z.suffix
            )));
        }
        let mut suffixes = std::collections::HashSet::new();
        for zone in &self.stub_zones {
            let key = super::configured_name_key(&zone.suffix).ok_or_else(|| {
                ConfigError::Invalid(format!("Invalid stub zone name: {}", zone.suffix))
            })?;
            if !suffixes.insert(key) {
                return Err(ConfigError::Invalid(format!(
                    "Duplicate stub zone name: {}",
                    zone.suffix
                )));
            }
        }

        if let Some(c) = self.clients.iter().find(|c| {
            !c.upstreams.is_empty()
                && c.ids.is_empty()
                && c.client_ids.is_empty()
                && c.mac.is_empty()
        }) {
            return Err(ConfigError::Invalid(format!(
                "Client '{}' has dedicated upstream DNS servers but nothing to match it by; set at least one of `ids`, `client_ids`, or `mac`",
                c.name
            )));
        }
        for ip in &self.upstreams {
            self.reject_loop("default upstream DNS server", SocketAddr::new(*ip, 53))?;
        }
        for ip in &self.bootstrap {
            self.reject_loop(
                "address lookup server for encrypted DNS",
                SocketAddr::new(*ip, 53),
            )?;
        }
        for ip in &self.root_hints {
            self.reject_loop("root DNS server", SocketAddr::new(*ip, 53))?;
        }
        for raw in &self.fallback_upstreams {
            for target in numeric_upstream_endpoints(raw) {
                self.reject_loop("fallback upstream DNS server", target)?;
            }
        }
        for raw in &self.upstream_urls {
            for target in numeric_upstream_endpoints(raw) {
                self.reject_loop("encrypted upstream DNS server", target)?;
            }
        }
        for zone in &self.stub_zones {
            for raw in &zone.servers {
                for target in numeric_upstream_endpoints(raw) {
                    self.reject_loop(&format!("stub zone '{}'", zone.suffix), target)?;
                }
            }
        }
        for client in &self.clients {
            for raw in &client.upstreams {
                for target in numeric_upstream_endpoints(raw) {
                    self.reject_loop(
                        &format!("dedicated upstream DNS server of client '{}'", client.name),
                        target,
                    )?;
                }
            }
        }
        if self.upstream_concurrency > MAX_UPSTREAMS_PER_RESOLVER {
            return Err(ConfigError::Invalid(format!(
                "Set `upstream_concurrency` to at most {MAX_UPSTREAMS_PER_RESOLVER}"
            )));
        }

        Ok(())
    }

    /// Selection goes by round-trip time, so plain upstreams nearly always win and most queries
    /// leave in plain text.
    pub fn mixes_plain_and_encrypted_upstreams(&self) -> bool {
        let (encrypted, plain) = self.upstream_url_counts();
        self.backend != BackendKind::Recurse
            && encrypted > 0
            && (plain > 0 || !self.upstreams.is_empty())
    }

    /// Entries of `upstream_urls` that leave encrypted, then those that leave in plain text.
    pub fn upstream_url_counts(&self) -> (usize, usize) {
        let encrypted = self
            .upstream_urls
            .iter()
            .filter(|url| upstream_url_is_encrypted(url))
            .count();
        (encrypted, self.upstream_urls.len() - encrypted)
    }
}

fn upstream_url_is_encrypted(url: &str) -> bool {
    url.trim().split_once("://").is_some_and(|(scheme, _)| {
        matches!(
            scheme.to_ascii_lowercase().as_str(),
            "tls" | "https" | "quic" | "h3" | "odoh" | "ohttp" | "sdns"
        )
    })
}

/// `socks5://IP[:port]`, port 1080 when left out. Credentials in the URL are refused so they stay in
/// the keys that are kept secret.
pub(crate) fn parse_upstream_proxy(raw: &str) -> Option<SocketAddr> {
    let (scheme, authority) = raw.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("socks5") {
        return None;
    }
    let addr = authority.parse::<SocketAddr>().ok().or_else(|| {
        let host = authority
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(authority);
        host.parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 1080))
    })?;
    (addr.port() != 0).then_some(addr)
}

pub(crate) fn valid_upstream_spec(raw: &str, allow_plain_ip: bool) -> bool {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return false;
    }
    if allow_plain_ip && (raw.parse::<IpAddr>().is_ok() || raw.parse::<SocketAddr>().is_ok()) {
        return true;
    }
    if raw.starts_with("sdns://") {
        return crate::stamp::dnscrypt_upstream(raw).is_some();
    }

    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "udp" | "tcp" | "tls" | "https" | "quic" | "h3" | "odoh" | "ohttp"
    ) {
        return false;
    }
    if rest.is_empty() || rest.matches('#').count() > 1 {
        return false;
    }

    let (endpoint, sni) = match rest.split_once('#') {
        Some((endpoint, sni)) if !sni.trim().is_empty() => (endpoint, Some(sni)),
        Some(_) => return false,
        None => (rest, None),
    };
    if sni.is_some_and(|value| value.chars().any(char::is_whitespace)) {
        return false;
    }

    let (authority, path) = endpoint.split_at(endpoint.find('/').unwrap_or(endpoint.len()));
    valid_authority(authority.trim())
        && (!matches!(scheme.as_str(), "odoh" | "ohttp")
            || parse_oblivious_upstream_path(path).is_some())
}

/// The proxy or relay path and the target of an `odoh://` or `ohttp://` upstream.
#[derive(Debug, PartialEq, Eq)]
pub struct ObliviousUpstreamPath<'a> {
    pub relay_path: &'a str,
    /// `host[:port]`, as written in `targethost`.
    pub target_host: &'a str,
    pub target_path: &'a str,
}

/// Reads `/relay-path?targethost=HOST[:PORT]&targetpath=/path`, what follows the authority of an
/// `odoh://` or `ohttp://` upstream. The values are taken as written, not percent-decoded.
pub fn parse_oblivious_upstream_path(path: &str) -> Option<ObliviousUpstreamPath<'_>> {
    let (relay_path, query) = path.split_once('?')?;
    let (mut target_host, mut target_path) = (None, None);
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        let slot = match name {
            "targethost" => &mut target_host,
            "targetpath" => &mut target_path,
            _ => return None,
        };
        if slot.replace(value).is_some() {
            return None;
        }
    }
    let parsed = ObliviousUpstreamPath {
        relay_path,
        target_host: target_host?,
        target_path: target_path?,
    };
    (valid_doh_path(parsed.relay_path)
        && valid_doh_path(parsed.target_path)
        && valid_odoh_target_host(parsed.target_host))
    .then_some(parsed)
}

/// A DNS name or an IP, with an optional port; an IPv6 address in brackets.
fn valid_odoh_target_host(authority: &str) -> bool {
    if authority.starts_with('[') {
        return valid_authority(authority);
    }
    let host = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    authority.matches(':').count() <= 1
        && valid_authority(authority)
        && (host.parse::<Ipv4Addr>().is_ok() || valid_dns_name(host))
}

/// `host[:port]` or `[ipv6][:port]`, with a nonzero port.
fn valid_authority(authority: &str) -> bool {
    // No upstream takes credentials; a userinfo would be read as the host and logged with it.
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(close) = bracketed.find(']') else {
            return false;
        };
        if bracketed[..close].parse::<IpAddr>().is_err() {
            return false;
        }
        let tail = &bracketed[close + 1..];
        return tail.is_empty()
            || tail
                .strip_prefix(':')
                .and_then(|value| value.parse::<u16>().ok())
                .is_some_and(|port| port != 0);
    }

    if authority.matches(':').count() == 1 {
        let Some((host, value)) = authority.rsplit_once(':') else {
            return false;
        };
        return !host.trim().is_empty() && value.parse::<u16>().ok().is_some_and(|port| port != 0);
    }

    !authority.chars().any(char::is_whitespace)
}

/// The upstream's numeric endpoints. An `odoh://` or `ohttp://` upstream has two, the proxy or
/// relay and the target, and either one pointing here would loop.
fn numeric_upstream_endpoints(raw: &str) -> impl Iterator<Item = SocketAddr> {
    let target = raw
        .trim()
        .split_once("://")
        .filter(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("odoh") || scheme.eq_ignore_ascii_case("ohttp")
        })
        .and_then(|(_, rest)| {
            let endpoint = rest.split('#').next().unwrap_or_default();
            parse_oblivious_upstream_path(&endpoint[endpoint.find('/')?..])
        })
        .and_then(|odoh| numeric_upstream_endpoint(&format!("https://{}", odoh.target_host)));
    numeric_upstream_endpoint(raw).into_iter().chain(target)
}

/// `None` for a name.
fn numeric_upstream_endpoint(raw: &str) -> Option<SocketAddr> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with("sdns://") {
        return crate::stamp::dnscrypt_upstream(raw).map(|stamp| stamp.addr);
    }
    let (scheme, rest) = raw
        .split_once("://")
        .map(|(scheme, rest)| (scheme.to_ascii_lowercase(), rest))
        .unwrap_or_else(|| ("udp".to_string(), raw));
    let default_port = match scheme.as_str() {
        "udp" | "tcp" => 53,
        "tls" | "quic" => 853,
        "https" | "h3" | "odoh" | "ohttp" => 443,
        _ => return None,
    };
    let authority = rest
        .split('#')
        .next()
        .unwrap_or(rest)
        .split('/')
        .next()
        .unwrap_or(rest)
        .trim();
    if authority.eq_ignore_ascii_case("localhost") {
        return Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            default_port,
        ));
    }
    if let Some((host, value)) = authority.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            let port = value.parse::<u16>().ok().filter(|port| *port != 0)?;
            return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
        }
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed.find(']')?;
        let ip = bracketed[..close].parse::<IpAddr>().ok()?;
        let tail = &bracketed[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')?
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)?
        };
        return Some(SocketAddr::new(ip, port));
    }
    if let Ok(ip) = authority.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, default_port));
    }
    let (host, port) = authority.rsplit_once(':')?;
    let ip = host.parse::<IpAddr>().ok()?;
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests;
