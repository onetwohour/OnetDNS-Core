use std::net::{IpAddr, SocketAddr};

use onetdns_core::{HttpsOrigin, IpNet};

use super::controls::FilterApply;
use super::precondition::IfMatch;

pub(super) const SESSION_COOKIE: &str = "onetdns_session";

/// Browsers take a `__Host-` cookie only without Domain, so no subdomain can overwrite it.
pub(super) const SECURE_SESSION_COOKIE: &str = "__Host-onetdns_session";

#[derive(Clone, Copy)]
pub(super) struct ConnInfo {
    pub(super) peer: SocketAddr,
    pub(super) local_port: u16,
    pub(super) https: bool,
}

#[derive(Default)]
/// On the plain listener only `trusted` peers may use `origins` and X-Forwarded-For.
pub struct ProxyPolicy {
    pub trusted: Vec<IpNet>,
    pub origins: Vec<HttpsOrigin>,
    pub allow: Vec<IpNet>,
}

impl ProxyPolicy {
    fn trusts(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(&ip))
    }

    fn admits(&self, client: Option<IpAddr>) -> bool {
        self.allow.is_empty()
            || client.is_some_and(|ip| self.allow.iter().any(|net| net.contains(&ip)))
    }

    /// The first untrusted address from the right: clients can write anything on the left.
    fn forwarded_client(&self, forwarded_for: &str) -> Option<IpAddr> {
        for entry in forwarded_for.rsplit(',') {
            let ip = entry.trim().parse::<IpAddr>().ok()?.to_canonical();
            if !self.trusts(ip) {
                return Some(ip);
            }
        }
        None
    }
}

pub(super) struct Caller {
    pub(super) peer: Option<SocketAddr>,
    pub(super) route: Route,
    pub(super) filter_apply: FilterApply,
    pub(super) if_match: Option<IfMatch>,
    pub(super) create_only: bool,
}

pub(super) enum Route {
    Local,
    Proxied { client: Option<IpAddr> },
    Https,
}

impl Route {
    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Proxied { .. } => "proxy",
            Self::Https => "https",
        }
    }
}

impl Caller {
    pub(super) fn direct(peer: Option<SocketAddr>) -> Self {
        Self {
            peer,
            route: Route::Local,
            filter_apply: FilterApply::Wait,
            if_match: None,
            create_only: false,
        }
    }

    pub(super) fn public(&self) -> bool {
        !matches!(self.route, Route::Local)
    }

    pub(super) fn label(&self) -> String {
        let peer = self.peer.map(|value| value.to_string()).unwrap_or_default();
        match &self.route {
            Route::Proxied {
                client: Some(client),
            } => format!("{client} via {peer}"),
            Route::Proxied { client: None } => format!("unknown via {peer}"),
            Route::Local | Route::Https => peer,
        }
    }

    /// An IPv6 client is its /64, which one host usually holds whole.
    pub(super) fn login_source(&self) -> String {
        let client = match &self.route {
            Route::Local => return "local".to_string(),
            Route::Proxied { client } => client.or(self.peer.map(|peer| peer.ip())),
            // Loopback peers can reach the HTTPS listener too, so they share the local key.
            Route::Https => match self.peer.map(|peer| peer.ip()) {
                Some(ip) if ip.is_loopback() => return "local".to_string(),
                ip => ip,
            },
        };
        client.map_or_else(
            || "unknown".to_string(),
            |ip| onetdns_core::admission::client_network(ip).to_string(),
        )
    }

    pub(super) fn cookie_name(&self) -> &'static str {
        if self.public() {
            SECURE_SESSION_COOKIE
        } else {
            SESSION_COOKIE
        }
    }

    /// Some browsers do not store a Secure cookie over plain loopback HTTP.
    pub(super) fn session_cookie(&self, token: &str, max_age: u64) -> String {
        let secure = if self.public() { " Secure;" } else { "" };
        format!(
            "{}={token};{secure} HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}",
            self.cookie_name()
        )
    }
}

/// Without a port the Host means 80, as it is compared with Origin.
#[derive(Debug, PartialEq, Eq)]
struct LoopbackAuthority {
    host: String,
    port: Option<u16>,
}

impl LoopbackAuthority {
    fn effective_port(&self) -> u16 {
        self.port.unwrap_or(80)
    }
}

/// Against DNS rebinding: a page could point its own name at loopback.
fn control_authority(value: &str, local_port: u16) -> Option<LoopbackAuthority> {
    let value = value.trim();
    if value.is_empty()
        || value.bytes().any(|byte| byte.is_ascii_whitespace())
        || value.contains(['/', '\\', '@', '#', '?'])
    {
        return None;
    }
    let authority = parse_loopback_authority(value)?;
    authority
        .port
        .is_none_or(|port| port == local_port)
        .then_some(authority)
}

fn parse_loopback_authority(value: &str) -> Option<LoopbackAuthority> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return address.ip().is_loopback().then(|| LoopbackAuthority {
            host: address.ip().to_string(),
            port: Some(address.port()),
        });
    }
    if let Some(inner) = value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        let ip = inner.parse::<std::net::IpAddr>().ok()?;
        return ip.is_loopback().then(|| LoopbackAuthority {
            host: ip.to_string(),
            port: None,
        });
    }
    if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        return ip.is_loopback().then(|| LoopbackAuthority {
            host: ip.to_string(),
            port: None,
        });
    }
    let (name, port) = match value.rsplit_once(':') {
        Some((name, port)) => (name, Some(port.parse::<u16>().ok()?)),
        None => (value, None),
    };
    name.eq_ignore_ascii_case("localhost")
        .then(|| LoopbackAuthority {
            host: "localhost".into(),
            port,
        })
}

/// Browsers do not apply the same-origin policy to WebSocket, so this is the only guard.
fn same_loopback_origin(origin: &str, host: &LoopbackAuthority) -> bool {
    let Some(authority) = origin.strip_prefix("http://") else {
        return false;
    };
    if authority.is_empty() || authority.contains(['/', '\\', '@', '#', '?']) {
        return false;
    }
    parse_loopback_authority(authority).is_some_and(|origin| {
        origin.host == host.host && origin.effective_port() == host.effective_port()
    })
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HostRejection {
    Misdirected,
    CrossOrigin,
    NotAllowed,
}

/// X-Forwarded-For counts only from a trusted proxy, or it could be forged to evade limits.
pub(super) fn control_caller(
    policy: &ProxyPolicy,
    peer: Option<SocketAddr>,
    local_port: u16,
    host: &str,
    origin: Option<&str>,
    forwarded_for: &str,
    https: bool,
) -> Result<Caller, HostRejection> {
    // A listener on the unspecified IPv6 address sees IPv4 peers in their mapped form.
    let peer = peer.map(|peer| SocketAddr::new(peer.ip().to_canonical(), peer.port()));
    let route = if https {
        check_public_origin(policy, host, origin)?;
        Route::Https
    } else if let Some(authority) = control_authority(host, local_port) {
        if origin.is_some_and(|value| !same_loopback_origin(value, &authority)) {
            return Err(HostRejection::CrossOrigin);
        }
        Route::Local
    } else if peer.is_some_and(|peer| policy.trusts(peer.ip())) {
        check_public_origin(policy, host, origin)?;
        Route::Proxied {
            client: policy.forwarded_client(forwarded_for),
        }
    } else {
        return Err(HostRejection::Misdirected);
    };
    let forwarded =
        !forwarded_for.trim().is_empty() && peer.is_some_and(|peer| policy.trusts(peer.ip()));
    let client = match &route {
        Route::Https => Some(peer.map(|peer| peer.ip())),
        Route::Proxied { client } => Some(*client),
        Route::Local if forwarded => Some(policy.forwarded_client(forwarded_for)),
        Route::Local => None,
    };
    if client.is_some_and(|client| !policy.admits(client)) {
        return Err(HostRejection::NotAllowed);
    }
    Ok(Caller {
        peer,
        route,
        filter_apply: FilterApply::Wait,
        if_match: None,
        create_only: false,
    })
}

fn check_public_origin(
    policy: &ProxyPolicy,
    host: &str,
    origin: Option<&str>,
) -> Result<(), HostRejection> {
    let public = policy
        .origins
        .iter()
        .find(|public| public.matches_host(host))
        .ok_or(HostRejection::Misdirected)?;
    if origin.is_some_and(|value| !public.matches_origin(value)) {
        return Err(HostRejection::CrossOrigin);
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/unit/api/caller.rs"]
mod tests;
