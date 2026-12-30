//! Who sent a request: the peer, the client a trusted proxy forwards, and the origin it addressed.

use std::net::{IpAddr, SocketAddr};

use onetdns_core::{HttpsOrigin, IpNet};

use super::controls::FilterApply;
use super::http::{SECURE_SESSION_COOKIE, SESSION_COOKIE};
use super::precondition::IfMatch;

#[derive(Default)]
/// Access from other machines. On the plain listener only `trusted` peers may use an `origins`
/// Host and have X-Forwarded-For read; others need a loopback Host.
pub struct ProxyPolicy {
    /// Addresses the reverse proxy connects from.
    pub trusted: Vec<IpNet>,
    /// HTTPS origins the proxy serves the dashboard on.
    pub origins: Vec<HttpsOrigin>,
    /// Allowed remote clients; empty allows all.
    pub allow: Vec<IpNet>,
}

impl ProxyPolicy {
    fn trusts(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(&ip))
    }

    /// An unknown client is allowed only when `allow` is empty.
    fn admits(&self, client: Option<IpAddr>) -> bool {
        self.allow.is_empty()
            || client.is_some_and(|ip| self.allow.iter().any(|net| net.contains(&ip)))
    }

    /// The first address from the right that is not a trusted proxy: clients can write anything on
    /// the left, and each proxy appends the address it saw, IPv4 perhaps in its mapped form. Stops
    /// at a non-address and returns `None`.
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

/// The sender of a request. Audit records, sign-in limits and the cookie form follow it.
pub(super) struct Caller {
    /// The TCP peer; the proxy when the request came through one.
    pub(super) peer: Option<SocketAddr>,
    pub(super) route: Route,
    /// `Background` when the request carries `Prefer: respond-async`.
    pub(super) filter_apply: FilterApply,
    pub(super) if_match: Option<IfMatch>,
    /// The request carries `If-None-Match: *`, so a PUT must not replace anything.
    pub(super) create_only: bool,
}

/// How a request reached this server.
pub(super) enum Route {
    /// A loopback connection to the plain HTTP listener.
    Local,
    /// A trusted reverse proxy forwarding to a public origin. `client` comes from X-Forwarded-For
    /// and is `None` when that is missing or malformed.
    Proxied { client: Option<IpAddr> },
    /// The HTTPS listener, reached at a public origin.
    Https,
}

impl Route {
    /// The name `/v1/auth` reports, which tells the dashboard which listener serves it.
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

    /// Reached through a public origin rather than a loopback address on this machine.
    pub(super) fn public(&self) -> bool {
        !matches!(self.route, Route::Local)
    }

    /// Source for audit records and logs, naming both client and proxy when proxied.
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

    /// The network a password attempt comes from. From a public origin it is the client's: through
    /// a proxy, the proxy's address would make every admin behind it one network, so it is used only
    /// when the client is unknown. An IPv6 client is its /64, which one host usually holds whole.
    /// Loopback requests all come from this machine and are one network; on Linux any address in
    /// 127.0.0.0/8 can connect.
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

    /// The Secure cookie when the request came to an HTTPS public origin.
    pub(super) fn session_cookie(&self) -> &'static str {
        if self.public() {
            SECURE_SESSION_COOKIE
        } else {
            SESSION_COOKIE
        }
    }
}

/// Origin read from a loopback Host header; the host is normalized to a lowercase name or IP
/// string. A Host without a port means 80, which is how it is compared with Origin.
#[derive(Debug, PartialEq, Eq)]
struct LoopbackAuthority {
    host: String,
    port: Option<u16>,
}

impl LoopbackAuthority {
    /// The port, with HTTP's 80 filled in when omitted.
    fn effective_port(&self) -> u16 {
        self.port.unwrap_or(80)
    }
}

/// Whether the Host header names this server; a port, if given, must be this socket's. This is
/// the DNS rebinding defense: without it an attacker's page could point its name at loopback and
/// call the control API through the browser.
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

/// Parses `host[:port]` and returns it only for a loopback host.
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

/// Whether Origin is the same origin as the loopback Host: scheme http, since the socket serves
/// plain HTTP, and the same host and effective port. A value with a path is not an Origin.
/// Comparing hosts alone would let a page on another local port call the API and WebSocket;
/// browsers do not apply the same-origin policy to WebSocket, so this check is the only guard
/// against cross-site WebSocket hijacking.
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
    /// Host is neither loopback nor a public origin reached through a trusted proxy.
    Misdirected,
    /// Origin differs from Host.
    CrossOrigin,
    /// The client is outside `allow`.
    NotAllowed,
}

/// Decides from Host and Origin whether to accept the request, and if so who sent it. A loopback
/// Host needs a matching loopback Origin. Any other Host is accepted only from a trusted reverse
/// proxy and only when listed as a public origin, with Origin, if present, equal to it; only then
/// is X-Forwarded-For read. Opening public origins to non-proxy connections would let another
/// local program pose as the proxy and forge X-Forwarded-For to evade sign-in limits.
///
/// The HTTPS listener (`https`) answers only at a public origin, from any peer, and ignores
/// X-Forwarded-For. A loopback origin there would be `https`, which no loopback check expects.
///
/// `allow` then filters remote clients. A request from a trusted proxy is checked by its
/// X-Forwarded-For client even with a loopback Host; otherwise a proxy that passes the client's
/// Host through would make it look local.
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

/// Host must be a public origin and Origin, if present, the same one.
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
