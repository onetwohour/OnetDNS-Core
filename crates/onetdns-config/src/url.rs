use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::formats::{valid_dns_name, valid_doh_path};
use crate::stamp::dnscrypt_upstream;

/// Some networks answer plain UDP 53 themselves. IP literals need no bootstrap.
pub(crate) const DEFAULT_UPSTREAM_URLS: [&str; 2] = [
    "h3://1.1.1.1/dns-query#cloudflare-dns.com",
    "h3://1.0.0.1/dns-query#cloudflare-dns.com",
];

pub(crate) const UPSTREAM_FORMS: &str =
    "udp|tcp|tls|https|quic|h3|odoh[+h3]|ohttp[+h3]://host[:port] or an sdns:// DNSCrypt stamp";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamScheme {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    H3,
    Odoh { h3: bool },
    Ohttp { h3: bool },
}

impl UpstreamScheme {
    pub fn of(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "udp" => Self::Udp,
            "tcp" => Self::Tcp,
            "tls" => Self::Tls,
            "https" => Self::Https,
            "quic" => Self::Quic,
            "h3" => Self::H3,
            "odoh" => Self::Odoh { h3: false },
            "odoh+h3" => Self::Odoh { h3: true },
            "ohttp" => Self::Ohttp { h3: false },
            "ohttp+h3" => Self::Ohttp { h3: true },
            _ => return None,
        })
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 53,
            Self::Tls | Self::Quic => 853,
            Self::Https | Self::H3 | Self::Odoh { .. } | Self::Ohttp { .. } => 443,
        }
    }

    pub fn is_oblivious(self) -> bool {
        matches!(self, Self::Odoh { .. } | Self::Ohttp { .. })
    }
}

pub(crate) fn split_scheme(url: &str) -> Option<(UpstreamScheme, &str)> {
    let (scheme, rest) = url.trim().split_once("://")?;
    Some((UpstreamScheme::of(scheme)?, rest))
}

/// An `@` left in `user:pa/ss@host` may follow a password, so then nothing is shown.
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

pub(crate) fn upstream_url_is_encrypted(url: &str) -> bool {
    let plain = |(scheme, _)| matches!(scheme, UpstreamScheme::Udp | UpstreamScheme::Tcp);
    url.trim().starts_with("sdns://") || split_scheme(url).is_some_and(|parts| !plain(parts))
}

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
        return dnscrypt_upstream(raw).is_some();
    }

    let Some((scheme, rest)) = split_scheme(raw) else {
        return false;
    };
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
        && (!scheme.is_oblivious() || parse_oblivious_upstream_path(path).is_some())
}

#[derive(Debug, PartialEq, Eq)]
pub struct ObliviousUpstreamPath<'a> {
    pub relay_path: &'a str,
    pub target_host: &'a str,
    pub target_path: &'a str,
}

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

fn valid_authority(authority: &str) -> bool {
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

pub(crate) fn numeric_upstream_endpoints(raw: &str) -> impl Iterator<Item = SocketAddr> {
    let target = split_scheme(raw)
        .filter(|(scheme, _)| scheme.is_oblivious())
        .and_then(|(_, rest)| {
            let endpoint = rest.split('#').next().unwrap_or_default();
            parse_oblivious_upstream_path(&endpoint[endpoint.find('/')?..])
        })
        .and_then(|odoh| numeric_upstream_endpoint(&format!("https://{}", odoh.target_host)));
    numeric_upstream_endpoint(raw).into_iter().chain(target)
}

fn numeric_upstream_endpoint(raw: &str) -> Option<SocketAddr> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with("sdns://") {
        return dnscrypt_upstream(raw).map(|stamp| stamp.addr);
    }
    let (scheme, rest) = if raw.contains("://") {
        split_scheme(raw)?
    } else {
        (UpstreamScheme::Udp, raw)
    };
    let default_port = scheme.default_port();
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
#[path = "../tests/unit/url.rs"]
mod tests;
